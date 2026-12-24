//! The inspector: what the cursor's cell or the selection holds, its blocks
//! and their call stacks, who made its memory, its pages, the stack of a
//! thread, and the wrong frees there. It stands beside the map, with the
//! legend under it or on a wide terminal beside it, and whole over the map
//! and the timeline (`e`).

use mlv_core::chunks::Besides;
use mlv_core::heap::{HeapErrorKind, TCACHE_STRUCT, WALKED};
use mlv_core::pages::{PAGE_SIZE, PageFlags};
use mlv_core::units::{counted, format_size, format_size_short};
use mlv_core::walk::ChunkState;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph};

use crate::app::App;
use crate::heapview::{
    BLOCK_LIST_MAX_CELL, CellBlock, CountBy, Holder, Holders, call_site_name, cell_blocks, error_summary, line_text,
    settled_errors, short_name, site_name, site_text, stack_line, untraced,
};
use crate::legend::{self, Legend};
use crate::paint::{FillOf, Look, Seen};
use crate::palette::{ColorMode, to_color};
use crate::ui::corefile;
use crate::ui::fit::{drop_to_fit, wrapped};
use crate::ui::minimap::{MINIMAP_ROWS, draw_minimap_braille, draw_minimap_image};
use crate::ui::{CURSOR_RGB, clip, dim, faint, keepers, named, names, ripples, thread_label};

/// Lines of the inspector kept for the description of the cursor's cell
/// when the legend is long.
const INSPECTOR_MIN_LINES: u16 = 16;

/// The style of a wrong free's summary.
pub(super) const ERROR: Style = Style::new().fg(Color::Indexed(203)).add_modifier(Modifier::BOLD);

/// The narrowest column the description or the legend reads well in: what
/// they have in the narrowest panel beside the map, inside its border.
const COLUMN_MIN: u16 = 38;

/// The widest column the legend takes beside the description.
const LEGEND_MAX: u16 = 60;

/// How much of what can be long the inspector lists.
#[derive(Clone, Copy)]
struct Limits {
    /// Rows of the call stack of a block, and of the one that made a
    /// mapping.
    frames: usize,
    origin_frames: usize,
    /// Blocks of the cell, the picked one among them.
    blocks: usize,
    /// Mappings that share the cell, and functions of a core file's threads
    /// whose frames on a stack do.
    mappings: usize,
}

/// Beside the map, where its rows are few.
const BESIDE: Limits = Limits { frames: 12, origin_frames: 8, blocks: 5, mappings: 8 };

/// There too, with the rows that the legend leaves it in a column of its own.
const ALONE: Limits = Limits { frames: 24, origin_frames: 16, ..BESIDE };

/// Over the map, where it scrolls: whole stacks. A coarse cell can hold
/// thousands of mappings and blocks, which the Mappings tab and a finer cell
/// list better.
const WHOLE: Limits = Limits { frames: usize::MAX, origin_frames: usize::MAX, blocks: 20, mappings: 100 };

/// The rows `lines` take in a panel `width` columns wide, wrapped as the
/// inspector draws them.
fn rows(lines: &[Line<'static>], width: usize) -> usize {
    lines.iter().map(|line| wrapped(line.clone(), width).len()).sum()
}

pub(super) fn kv(key: &str, value: impl Into<String>) -> Line<'static> {
    Line::from(vec![Span::styled(format!("{key:<8}"), dim()), Span::raw(value.into())])
}

/// The inspector beside the map: the description of the cursor's cell, the
/// minimap if it is on, and the legend, unless these two have an area of
/// their own.
pub(super) fn draw_inspector(f: &mut Frame, area: Rect, beside: Option<Rect>, app: &App, seen: &Seen) {
    let block = Block::bordered().title(" inspect ").border_style(faint());
    let inner = block.inner(area);
    f.render_widget(block, area);
    if let Some(beside) = beside {
        let block = Block::bordered().title(" legend ").border_style(faint());
        draw_legend(f, block.inner(beside), app, seen);
        f.render_widget(block, beside);
        let lines = description(app, seen, inner.width as usize, inner.height as usize, ALONE);
        f.render_widget(Paragraph::new(lines), inner);
        return;
    }
    let budget = inner.height.saturating_sub(INSPECTOR_MIN_LINES).max(6) as usize;
    let legend = legend::lines(app, seen, inner.width as usize, budget, app.now());
    let minimap_rows: u16 = if app.minimap && inner.height >= 30 { MINIMAP_ROWS } else { 0 };
    let [top, map_area, bottom] = Layout::vertical([
        Constraint::Min(4),
        Constraint::Length(if minimap_rows > 0 { minimap_rows + 2 } else { 0 }),
        Constraint::Length(legend.lines.len() as u16 + 1),
    ])
    .areas(inner);
    if minimap_rows > 0 {
        draw_minimap(f, map_area, app);
    }
    let lines = description(app, seen, inner.width as usize, top.height as usize, BESIDE);
    f.render_widget(Paragraph::new(lines), top);
    draw_legend_lines(f, bottom, app, legend);
}

fn draw_legend_lines(f: &mut Frame, area: Rect, app: &App, legend: Legend) {
    for (line, spot) in legend.spots {
        app.note(Rect { y: area.y + line as u16, height: 1, ..area }.intersection(area), spot);
    }
    f.render_widget(Paragraph::new(legend.lines), area);
}

/// The minimap in `area`, under its title.
fn draw_minimap(f: &mut Frame, area: Rect, app: &App) {
    match crate::graphics::graphics() {
        // An image where the terminal shows images.
        Some(g) => draw_minimap_image(f, area, app, g),
        None => draw_minimap_braille(f, area, app),
    }
}

/// The legend in a column of its own, with the minimap under it if it is on.
fn draw_legend(f: &mut Frame, area: Rect, app: &App, seen: &Seen) {
    let minimap_rows = if app.minimap && area.height >= 30 { MINIMAP_ROWS + 2 } else { 0 };
    let [top, map_area] = Layout::vertical([Constraint::Min(0), Constraint::Length(minimap_rows)]).areas(area);
    let legend = legend::lines(app, seen, top.width as usize, top.height as usize, app.now());
    draw_legend_lines(f, top, app, legend);
    if minimap_rows > 0 {
        draw_minimap(f, map_area, app);
    }
}

/// The whole inspector, over the map and the timeline: all there is to say
/// of the cursor's cell, which scrolls where the screen is too low for it,
/// with the legend in a column beside it, or after it where the screen is
/// too narrow for two.
pub(super) fn draw_whole(f: &mut Frame, area: Rect, app: &mut App, seen: &Seen) {
    f.render_widget(Clear, area);
    let inner = Block::bordered().inner(area);
    let beside = inner.width > 2 * COLUMN_MIN;
    let legend_width = if beside { (inner.width * 3 / 8).clamp(COLUMN_MIN, LEGEND_MAX) } else { 0 };
    let [about, side] = Layout::horizontal([Constraint::Min(0), Constraint::Length(legend_width)])
        .spacing(u16::from(beside))
        .areas(inner);
    let mut lines = description(app, seen, about.width as usize, usize::MAX, WHOLE);
    if beside {
        draw_legend(f, side, app, seen);
    } else {
        lines.push(Line::raw(""));
        lines.extend(legend::lines(app, seen, about.width as usize, usize::MAX, app.now()).lines);
    }
    let total = lines.len() as u16;
    let last = total.saturating_sub(about.height);
    // Another cell is described from its first row on.
    let cursor = app.hex.as_ref().map(|h| h.cursor).or(app.grid.cursor);
    let view = &mut app.inspector;
    if view.about != cursor {
        (view.about, view.scroll) = (cursor, 0);
    }
    (view.scroll, view.rows) = (view.scroll.min(last), about.height);
    let mut title = vec![(0, " inspect".to_string()), (0, " · e Esc back ".to_string())];
    if last > 0 {
        let shown = format!(" · lines {}–{} of {total}", view.scroll + 1, (view.scroll + about.height).min(total));
        title.splice(1..1, [(1, shown), (2, " · j/k PgUp/PgDn scroll".to_string())]);
    }
    drop_to_fit(&mut title, inner.width as usize, |parts| parts.iter().map(|(_, part)| part.chars().count()).sum());
    let title: String = title.into_iter().map(|(_, part)| part).collect();
    f.render_widget(Block::bordered().title(title).border_style(faint()), area);
    f.render_widget(Paragraph::new(lines).scroll((view.scroll, 0)), about);
}

/// What there is to say of the cursor's cell, or of the byte under the hex
/// cursor, in rows of `width` columns. Of a call stack, as much as the
/// `height` rows there are for all of it leave (see [`stack_shown`]).
fn description(app: &App, seen: &Seen, width: usize, height: usize, limits: Limits) -> Vec<Line<'static>> {
    let mut lines: Vec<Line> = Vec::new();
    // The rows left below `lines`: a section with a call stack shows as much
    // of it as fits there (see `call_stack_lines`).
    let left = |lines: &[Line<'static>]| height.saturating_sub(rows(lines, width));
    let geom = app.geometry();
    if let Some(ripple) = app.ripple_shown() {
        lines.extend(ripples::lines(app, ripple));
        lines.push(Line::raw(""));
    }
    // With the hex view open, describe the byte under the hex cursor.
    let (cursor, cell_bytes) = match &app.hex {
        Some(h) => (Some(h.cursor), 1),
        None => (app.grid.cursor, geom.bytes_per_cell),
    };
    if let Some(cursor) = cursor {
        let cell_end = cursor.saturating_add(cell_bytes);
        lines.push(Line::from(vec![Span::styled("cursor  ", dim()), Span::raw(format!("{cursor:#x}")).bold()]));
        lines.extend(named::lines(app, cursor, cell_end, width, height == usize::MAX));
        if app.hex.is_some() {
            lines.extend(value_lines(app, &seen.hex_bytes, seen.hex_word, width));
        } else {
            lines.push(kv("cell", format!("{} at {cursor:#x}", format_size(cell_bytes))));
            lines.push(kv("", format!("…{cell_end:#x}")));
            if app.cursor_fold().is_some() {
                lines.push(kv("folded", "into one line (u: unfold)"));
            }
            if app.shows_no_cell_at(cursor) {
                lines.push(kv("hidden", format!("{} (U: show it)", app.left_out())));
            }
        }
        if let Some((start, end)) = app.selected_range().filter(|_| app.hex.is_none()) {
            lines.extend(selection_lines(app, start, end));
        }
        if let Some(look) = &seen.cursor {
            lines.extend(look_lines(app, look));
        }
        lines.extend(error_lines(app, cursor, cell_end, width));
        lines.extend(page_lines(app, cursor, cell_end));
        let blocks = block_lines(app, cursor, cell_end, width, left(&lines), limits);
        let no_blocks = blocks.is_empty();
        lines.extend(blocks);
        lines.push(Line::raw(""));
        let at_start = app.view().vma_at(cursor);
        let shown = at_start.or_else(|| app.view().overlapping(cursor, cell_end).next());
        match shown {
            Some(v) => {
                if at_start.is_none() {
                    lines.push(Line::styled("(first mapping in this cell)", dim()));
                }
                lines.push(Line::from(vec![
                    Span::styled("mapping ", dim()),
                    Span::raw(v.display_name().to_string()).bold(),
                ]));
                lines.push(kv("range", format!("{:#x}", v.start)));
                lines.push(kv("", format!("…{:#x}", v.end)));
                let access = app.access_text(v);
                lines.push(kv("size", format!("{}  {access}  {}", format_size(v.len()), app.view().label_of(v))));
                let room = left(&lines);
                let frames = if no_blocks { limits.origin_frames } else { 0 };
                lines.extend(origin_lines(app, cursor, cell_end, frames, width, room));
                lines.extend(match &app.core {
                    Some(core) => {
                        let room = left(&lines);
                        corefile::frame_lines(app, core, v, (cursor, cell_end), limits.mappings, width, room)
                    }
                    None => stack_lines(app, cursor, v),
                });
                if v.is_file_backed() {
                    lines.push(kv("file", format!("offset {:#x}", v.offset)));
                    // A core file does not say which file it was.
                    if app.core.is_none() {
                        lines.push(kv("", format!("dev {:02x}:{:02x} inode {}", v.dev.0, v.dev.1, v.inode)));
                    }
                }
                let in_ram = app.view().residency().counts(v.start, v.end);
                if in_ram.known > 0 {
                    lines.push(kv(
                        "in RAM",
                        format!(
                            "{} of {}",
                            format_size_short(in_ram.resident() * PAGE_SIZE),
                            format_size_short(v.len())
                        ),
                    ));
                }
                match app.view().usage(v) {
                    _ if app.core.is_some() => lines.extend(held_lines(app, v)),
                    Some(u) => {
                        lines
                            .push(kv("RSS", format!("{}  PSS {}", format_size_short(u.rss), format_size_short(u.pss))));
                        lines.push(kv(
                            "",
                            format!("anon {}  swap {}", format_size_short(u.anonymous), format_size_short(u.swap)),
                        ));
                        lines.push(kv(
                            "",
                            format!("private {}  shared {}", format_size_short(u.private), format_size_short(u.shared)),
                        ));
                        if u.anon_huge > 0 {
                            lines.push(kv("THP", format_size_short(u.anon_huge)));
                        }
                    }
                    None if app.view().has_usage() => lines.push(kv("RSS", "not measured since it changed")),
                    None => lines.push(kv("RSS", "not measured (off, or not yet)")),
                }
            }
            None => {
                lines.push(Line::styled(format!("nothing is {} in this cell", app.mapped()), dim()));
                if let Some(p) = app.view().prev_vma(cursor) {
                    lines.push(kv("before", format!("{} ends", p.display_name())));
                    lines.push(kv("", format!("{} below", format_size(cursor.saturating_sub(p.end)))));
                }
                if let Some(n) = app.view().next_vma(cursor) {
                    lines.push(kv("after", format!("{} starts", n.display_name())));
                    lines.push(kv("", format!("{} above", format_size(n.start - cursor))));
                }
            }
        }
        let touching: Vec<_> = app.view().overlapping(cursor, cell_end).collect();
        if touching.len() > 1 {
            lines.push(Line::raw(""));
            lines.push(Line::styled(format!("{} mappings share this cell:", touching.len()), dim()));
            for v in touching.iter().take(limits.mappings) {
                lines.push(Line::raw(format!(
                    " {} {} {}",
                    format_size_short(v.len()),
                    app.access_text(v),
                    v.display_name().rsplit('/').next().unwrap_or("")
                )));
            }
            let more = touching.len().saturating_sub(limits.mappings);
            if more > 0 {
                lines.push(Line::styled(format!(" … and {more} more"), dim()));
            }
        }
    } else {
        lines.push(Line::styled("no data yet", dim()));
    }
    lines.into_iter().flat_map(|line| wrapped(line, width)).collect()
}

/// The number in the first `n` of `bytes`, 8 at most, the least significant
/// byte first.
pub(super) fn little_endian(bytes: &[u8], n: usize) -> Option<u64> {
    let mut le = [0u8; 8];
    le[..n].copy_from_slice(bytes.get(..n)?);
    Some(u64::from_le_bytes(le))
}

/// The value under the hex cursor, from `bytes`, read from the cursor on
/// with the least significant byte first, as x86-64 and aarch64 store
/// numbers: as integers of 1, 2, 4 and 8 bytes, signed too where that
/// differs, as a double and as a C string. Then where `word`, the word
/// that holds the cursor, points, if it points into a mapping.
fn value_lines(app: &App, bytes: &[u8], word: Option<u64>, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let value = |n: usize| little_endian(bytes, n);
    for n in [1usize, 2, 4, 8] {
        let Some(v) = value(n) else { break };
        let bits = n as u32 * 8;
        let hex = format!("{v:#0w$x}", w = 2 * n + 2);
        match n {
            1 if v.to_le_bytes()[0].is_ascii_graphic() => {
                lines.push(kv("u8", format!("{v}  {hex}  '{}'", v as u8 as char)))
            }
            8 => {
                lines.push(kv("u64", v.to_string()));
                lines.push(kv("", hex));
            }
            _ => lines.push(kv(&format!("u{bits}"), format!("{v}  {hex}"))),
        }
        // Negative as a signed integer: its two's complement value.
        if v >> (bits - 1) & 1 == 1 {
            let signed = ((v << (64 - bits)) as i64) >> (64 - bits);
            lines.push(kv(&format!("i{bits}"), signed.to_string()));
        }
    }
    if let Some(v) = value(8) {
        lines.push(kv("f64", super::hex::float(v)));
    }
    if !bytes.is_empty() {
        lines.push(kv("string", clip(&super::hex::c_string(bytes), width.saturating_sub(8))));
    }
    if let Some((target, what)) = word.and_then(|w| app.pointer_target(w)) {
        lines.push(kv("pointer", format!("→ {target}")));
        lines.push(kv("", clip(&what, width.saturating_sub(8))));
    }
    lines
}

/// What the range selected with `v` holds: how much of it is mapped, how
/// much is in RAM, where pages have been scanned, and its heap blocks.
pub(super) fn selection_totals(app: &App, start: u64, end: u64) -> [Option<String>; 3] {
    let mapped: u64 = app.view().overlapping(start, end).map(|v| v.end.min(end) - v.start.max(start)).sum();
    let residency = app.view().residency();
    let scanned = residency.counts(start, end).known > 0;
    let heap = app.view().heap();
    let blocks = heap.since_ns.map(|_| heap.summary(start, end)).filter(|s| s.count > 0);
    [
        Some(format!("{} mapped", format_size_short(mapped))),
        scanned.then(|| format!("{} in RAM", format_size_short(residency.resident_bytes(start, end)))),
        blocks.map(|s| format!("heap {} in {}", format_size_short(s.allocated), counted(s.count, "block"))),
    ]
}

/// The range selected with `v`: where it is, and what it holds.
fn selection_lines(app: &App, start: u64, end: u64) -> Vec<Line<'static>> {
    let mark = Style::new().fg(to_color(CURSOR_RGB, app.truecolor)).bold();
    let mut lines = vec![
        Line::from(vec![Span::styled(format!("{:<8}", "select"), mark), Span::raw(format!("{start:#x}"))]),
        kv("", format!("…{end:#x}  {}", format_size(end - start))),
    ];
    let [mapped, in_ram, heap] = selection_totals(app, start, end);
    lines.push(kv("", mapped.into_iter().chain(in_ram).collect::<Vec<_>>().join(", ")));
    lines.extend(heap.map(|total| kv("", total)));
    lines.push(kv("keys", "Z: fit to screen · B: history"));
    lines.push(kv("", "p: pointers into it · Esc: end"));
    lines
}

/// The two characters the map draws for a cell that looks as `look` does.
pub(super) fn look_swatch(app: &App, look: &Look) -> Span<'static> {
    let face = look.face(app.truecolor);
    let glyph = if app.grid.size.is_dense() { "█" } else { face.glyph() };
    Span::styled(glyph.repeat(2), Style::new().fg(face.color().unwrap_or(look.color)))
}

/// What the hatching, the shade and the bar of the cursor's cell say, in words.
pub(super) fn look_reasons(app: &App, look: &Look) -> [Option<String>; 3] {
    let fill = look.fill.filter(|_| !look.unknown && !look.unscanned()).map(|fill| {
        let of = match (fill.of, &app.solo) {
            (FillOf::Mapped, _) => "mapped".to_string(),
            (FillOf::LiveBlocks, _) => "in live blocks".to_string(),
            (FillOf::Solo, Some(solo)) => format!("in {}", legend::solo_blocks(solo)),
            (FillOf::Solo, None) => "in the chosen blocks".to_string(),
        };
        format!("{} {of}", fill.level().phrase())
    });
    let contents = match (look.lacking, look.unknown && !app.grid.size.is_dense()) {
        (true, _) => Some("contents not known".to_string()),
        (false, true) => Some("contents unknown".to_string()),
        (false, false) => None,
    };
    let light = app.ripple_shown().zip(app.cursor_cell());
    let light = light.map(|(ripple, (start, end))| ripples::reached(ripple, start, end));
    [contents, light.or_else(|| look.in_ram.map(|step| step.phrase().to_string())), fill]
}

/// How the cursor's cell looks on the map, which the cursor hides, and
/// what its color, shade and bar say: the legend's entry for it, in words.
fn look_lines(app: &App, look: &Look) -> Vec<Line<'static>> {
    let why: Vec<String> = look_reasons(app, look).into_iter().flatten().collect();
    let mut lines = vec![Line::from(vec![
        Span::styled(format!("{:<8}", "looks"), dim()),
        look_swatch(app, look),
        Span::raw(format!(" {}", legend::hue_label(app, &look.hue))),
    ])];
    if !why.is_empty() {
        lines.push(kv("", why.join(", ")));
    }
    lines
}

/// Of the part of a cell in which blocks can be that memlive does not know.
const REST_UNKNOWN: &str = "rest unknown";

/// The traced heap blocks in the cursor's cell: for a small cell each block
/// with its size, age, thread and site, and the call stack of the one picked
/// with `i`, in the `room` rows the panel has left; for a large one the
/// totals.
fn block_lines(app: &App, start: u64, end: u64, width: usize, room: usize, limits: Limits) -> Vec<Line<'static>> {
    let heap = app.view().heap();
    if heap.since_ns.is_none() {
        return Vec::new();
    }
    let s = heap.summary(start, end);
    let Besides { overhead, free, partly_unknown } = app.view().besides_blocks(start, end);
    let mut lines = Vec::new();
    if s.allocated + s.known_free + overhead == 0 && heap.pool_blocks_in(start, end).next().is_none() {
        return lines;
    }
    // A cell small enough to list its blocks counts each block in it, also
    // one that starts before it: inside a block, a cell of 16 bytes holds
    // none that starts there. A larger cell counts the blocks that start in
    // it, as its summary does.
    let count = if end - start <= BLOCK_LIST_MAX_CELL { heap.overlapping(start, end).count() as u64 } else { s.count };
    let blocks = if count == 1 { "1 block".to_string() } else { format!("{count} blocks") };
    let live = format!("{} in {blocks}", format_size_short(s.allocated));
    let and_more = partly_unknown && free > 0;
    let free = match partly_unknown && free == 0 {
        true => REST_UNKNOWN.to_string(),
        false => format!("{} free", format_size_short(free)),
    };
    let rest = format!("{} overhead, {free}", format_size_short(overhead));
    match (s.allocated, overhead) {
        (_, 0) => lines.push(kv("heap", format!("{live}, {free}"))),
        // Bytes that malloc keeps for itself, or what it rounds a block up to.
        (0, _) => lines.push(kv("heap", rest)),
        _ => lines.extend([kv("heap", live), kv("", rest)]),
    }
    if and_more {
        lines.push(kv("", REST_UNKNOWN));
    }
    if end - start > BLOCK_LIST_MAX_CELL {
        lines.extend(mostly(app, start, end).map(|who| kv("mostly", clip(&who, width.saturating_sub(8)))));
        return lines;
    }
    let now = app.latest_shown();
    let blocks = cell_blocks(heap, start, end);
    let picked = app.picked_block(start, &blocks);
    // So many blocks at a time, the picked one among them.
    let first = (picked + 1).saturating_sub(limits.blocks);
    if first > 0 {
        lines.push(Line::styled(format!("… {first} more blocks before"), dim()));
    }
    for (i, b) in blocks.iter().enumerate().skip(first).take(limits.blocks) {
        // A block a heap walk found has no age, thread or site of its own.
        let (when, site) = match (&b.pool, b.stack) {
            (None, WALKED) if app.core.is_some() => ("in use".to_string(), String::new()),
            (None, TCACHE_STRUCT) if app.core.is_some() => {
                ("in use".to_string(), format!("glibc's per-thread cache of thread {}", thread_label(app, b.tid)))
            }
            (Some(pool), _) => (format!("pool {pool} t{}", b.tid), site_text(heap, b.stack)),
            (None, WALKED) => {
                (format!("from the heap walk at +{:.1}s", app.timeline.rel(b.born_ns)), site_name(heap, b.stack))
            }
            (None, TCACHE_STRUCT) => (
                format!("from the heap walk at +{:.1}s", app.timeline.rel(b.born_ns)),
                format!("glibc's per-thread cache of thread {}", thread_label(app, b.tid)),
            ),
            (None, _) => {
                let age = now.saturating_sub(b.born_ns) as f64 / 1e9;
                (format!("{age:.1}s t{}", b.tid), site_text(heap, b.stack))
            }
        };
        let mark = if blocks.len() > 1 && i == picked { "▸" } else { "" };
        lines.push(Line::from(vec![
            Span::styled(mark, Style::new().fg(Color::Yellow).bold()),
            Span::styled(format!("{:#x} ", b.addr), Style::new().fg(Color::White)),
            Span::raw(format!("{} ", format_size_short(b.size))),
            Span::styled(when, dim()),
        ]));
        if !site.is_empty() {
            lines.push(Line::styled(format!("  {}", names::short(&site, width.saturating_sub(2))), dim()));
        }
    }
    let after = blocks.len().saturating_sub(first + limits.blocks);
    if after > 0 {
        lines.push(Line::styled(format!("… and {after} more blocks"), dim()));
    }
    if let Some(b) = blocks.get(picked) {
        lines.extend(keepers::way_lines(app, b, width, limits.blocks));
        let room = room.saturating_sub(rows(&lines, width));
        lines.extend(call_stack_lines(heap, b, blocks.len(), width, room, limits.frames));
    }
    // Where glibc keeps the free memory here, as the latest walk found it.
    let free: Vec<_> = heap.walked_free_in(start, end).collect();
    for &(s, e, state) in free.iter().take(2) {
        let walk = heap.last_walk.filter(|_| app.core.is_none());
        let at = walk.map(|w| format!(" at the heap walk (+{:.1}s)", app.timeline.rel(w.ts_ns)));
        lines.push(Line::from(vec![
            Span::styled(format!("{s:#x} "), Style::new().fg(Color::White)),
            Span::raw(format!("{} free", format_size_short(e - s))),
            Span::styled(at.unwrap_or_default(), dim()),
        ]));
        lines.push(Line::styled(format!("  {}", free_chunk_place(app, state)), dim()));
    }
    if free.len() > 2 {
        lines.push(Line::styled(format!("… and {} more free chunks", free.len() - 2), dim()));
    }
    lines
}

/// Who holds the most live bytes of `[start, end)`, as the map colors its
/// cell (the thread in the thread mode, the site otherwise), with the share
/// of the live bytes there that it holds. No core file tells who.
pub(super) fn mostly(app: &App, start: u64, end: u64) -> Option<String> {
    if app.core.is_some() {
        return None;
    }
    let by = if app.color_mode == ColorMode::Thread { CountBy::Thread } else { CountBy::Site };
    let mut holders = Holders::new(app.view().heap(), by, None);
    let held = holders.count(start, end);
    let (holder, bytes) = held.top?;
    let who = match holder {
        Holder::Site(i) => short_name(holders.name(i)).to_string(),
        Holder::Thread(tid) => format!("thread {}", thread_label(app, tid)),
        Holder::Untraced => "blocks found by a heap walk".to_string(),
    };
    // Rounded down, so that 100% means all of them.
    let percent = bytes * 100 / held.bytes.max(1);
    Some(if percent == 0 { format!("{who} (<1%)") } else { format!("{who} ({percent}%)") })
}

/// The call stack of a block, innermost first, a row for each function of
/// the frames' sources (those the compiler inlined marked so, each with its
/// file and line where known): the rows inside the allocator dimmed, the
/// site bold, then its callers. A stack not named yet has a row for each
/// frame, its address. At most `most` rows, fewer where the panel has fewer
/// `room` rows left (see [`stack_shown`]).
fn call_stack_lines(
    heap: &mlv_core::heap::Heap,
    b: &CellBlock,
    of: usize,
    width: usize,
    room: usize,
    most: usize,
) -> Vec<Line<'static>> {
    let Some(st) = heap.stack(b.stack).filter(|st| !st.frames.is_empty()) else { return Vec::new() };
    // Said here too: the inspector may lack the rows to reach the stack's end.
    let cut = if st.cut { format!(", cut at {}", st.frames.len()) } else { String::new() };
    let which = if of > 1 { format!("{:#x}{cut} (i: next)", b.addr) } else { format!("{:#x}{cut}", b.addr) };
    let mut lines = vec![kv("stack", which)];
    let rows = stack_rows(&st);
    let ends = |shown| stack_end(&st, rows.len(), shown).is_some() || !st.is_named();
    let shown = stack_shown(rows.len(), most, room.saturating_sub(self::rows(&lines, width)), ends);
    if shown == 0 {
        return vec![kv("stack", "no room for it here (e: show all)")];
    }
    for (i, row) in rows.iter().enumerate().take(shown) {
        let style = match st.site_line {
            Some(site) if i == site => Style::new().bold(),
            Some(site) if i < site => dim(),
            _ => Style::new(),
        };
        lines.push(Line::styled(format!("  {}", names::short(row, width.saturating_sub(2))), style));
    }
    if let Some(end) = stack_end(&st, rows.len(), shown) {
        lines.push(Line::styled(clip(&end, width), dim()));
    } else if !st.is_named() {
        let why = if heap.names_to_come() { "looking up the names…" } else { "names not recorded" };
        lines.push(Line::styled(format!("  ({why})"), dim()));
    }
    lines
}

/// How many of a stack's `rows` to show: at most `most`, and within the
/// `room` rows the panel has left, with a row kept for the line that ends
/// the stack, if one follows when `shown` rows are (`ends(shown)`). Cut at
/// the panel's bottom instead, the stack would lose that line, which says
/// how many callers follow, and look whole.
fn stack_shown(rows: usize, most: usize, room: usize, ends: impl Fn(usize) -> bool) -> usize {
    let shown = rows.min(most);
    if shown + usize::from(ends(shown)) <= room { shown } else { room.saturating_sub(1) }
}

/// The rows of a call stack, innermost first: each function of the frames'
/// sources as [`line_text`] writes it once named, each frame's address
/// before.
fn stack_rows(st: &mlv_core::stacks::StackRef<'_>) -> Vec<String> {
    if st.is_named() {
        st.lines().map(|l| line_text(l, true)).collect()
    } else {
        st.frames.iter().map(|pc| format!("{pc:#x}")).collect()
    }
}

/// What follows the first `shown` rows of a stack: how many more callers it
/// has (a row for each function, inlined ones too, once named), and whether
/// it was cut, its outer callers missing (it went deeper than the frames
/// kept, or they were not found).
fn stack_end(st: &mlv_core::stacks::Stack, rows: usize, shown: usize) -> Option<String> {
    let more = rows.saturating_sub(shown);
    let n = st.frames.len();
    match (more, st.cut) {
        (0, false) => None,
        (0, true) => Some(format!("  … the stack is cut at {}", counted(n as u64, "frame"))),
        (more, false) => Some(format!("  … {more} more callers")),
        (more, true) => Some(format!("  … {more} more callers, cut at {}", counted(n as u64, "frame"))),
    }
}

/// Who made the memory under the cursor: the traced call, the function that
/// made it, its thread and time; and the call stack, innermost first, the C
/// library's and the allocator's frames dimmed and the call site bold. At
/// most `most` rows of the stack, none where the cell holds blocks whose own
/// stacks the inspector shows, and no more than the `room` rows the panel
/// has left (see [`stack_shown`]).
fn origin_lines(app: &App, start: u64, end: u64, most: usize, width: usize, room: usize) -> Vec<Line<'static>> {
    let view = app.view();
    let Some(o) = view.origin_at(start).or_else(|| view.origins_in(start, end).next()) else { return Vec::new() };
    let call = format!("{} in ", view.call_name(o));
    let site = names::short(&call_site_name(view, o.stack), width.saturating_sub(8 + call.len()));
    let mut lines = vec![
        kv("made by", call + &site),
        kv(
            "",
            clip(
                &format!("thread {}, +{:.1}s", thread_label(app, o.tid), app.timeline.rel(o.ts_ns)),
                width.saturating_sub(8),
            ),
        ),
    ];
    let Some(st) = view.heap().stack(o.stack).filter(|st| most > 0 && !st.frames.is_empty()) else { return lines };
    // The call site's row: the place of its function among the stack's.
    let site = view.call_site(o.stack).and_then(|site| st.lines().position(|l| l == site));
    let rows = stack_rows(&st);
    let ends = |shown| stack_end(&st, rows.len(), shown).is_some();
    let shown = stack_shown(rows.len(), most, room.saturating_sub(self::rows(&lines, width)), ends);
    for (i, row) in rows.iter().enumerate().take(shown) {
        let style = match site {
            Some(s) if i == s => Style::new().bold(),
            Some(s) if i < s => dim(),
            None => dim(),
            _ => Style::new(),
        };
        lines.push(Line::styled(format!("  {}", names::short(row, width.saturating_sub(2))), style));
    }
    if let Some(end) = stack_end(&st, rows.len(), shown) {
        lines.push(Line::styled(clip(&end, width), dim()));
    }
    lines
}

/// Where a free chunk is kept, in words.
pub(super) fn free_chunk_place(app: &App, state: ChunkState) -> String {
    match state {
        ChunkState::Tcache { tid } if tid != 0 => format!("in the cache (tcache) of thread {}", thread_label(app, tid)),
        ChunkState::Tcache { .. } => "in a thread's cache (tcache)".into(),
        ChunkState::Binned => "in a free list (bin) of its arena".into(),
        ChunkState::Top => "at the top of its arena, where new blocks are taken from".into(),
        other => other.describe(),
    }
}

/// What the inspector says about a thread stack under the cursor: whose it
/// is, and how deep the thread uses it. A stack grows down from its end.
fn stack_lines(app: &App, cursor: u64, v: &mlv_core::Vma) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let depth = |tid: u32, top: u64| {
        let t = app.view().threads().get(&tid)?;
        let now = t.sp.filter(|sp| *sp <= top).map(|sp| format_size_short(top - sp))?;
        let deepest = t.sp_lowest.filter(|sp| *sp <= top).map(|sp| format_size_short(top - sp)).unwrap_or_default();
        Some(kv("depth", format!("{now} now, {deepest} at most")))
    };
    if v.name.as_deref() == Some("[stack]") {
        lines.push(kv("thread", format!("{} (main)", thread_label(app, app.target.pid))));
        lines.extend(depth(app.target.pid, v.end));
        return lines;
    }
    let Some(st) = app.view().stack_in_mapping_of(cursor) else { return lines };
    let who = match st.owner {
        Some(tid) => thread_label(app, tid),
        None => format!("none now, kept by glibc (was {})", thread_label(app, st.last_owner)),
    };
    if cursor >= st.end {
        lines.push(kv("part", "thread descriptor and TLS data"));
    } else if st.exact {
        lines.push(kv("part", format!("thread stack, {}", format_size_short(st.end - st.start))));
    } else {
        // Created before tracing started: bounds are the whole mapping.
        lines.push(kv("part", format!("thread stack, {} mapping", format_size_short(st.end - st.start))));
    }
    lines.push(kv("thread", who));
    if let Some(tid) = st.owner {
        lines.extend(depth(tid, st.end));
    }
    lines
}

/// How much of a core file's mapping is known, from where, and why not the rest;
/// and whether its permissions are all told.
fn held_lines(app: &App, v: &mlv_core::Vma) -> Vec<Line<'static>> {
    let Some(m) = app.core.as_ref().and_then(|c| c.mapping(v.start)) else { return Vec::new() };
    let mut lines = Vec::new();
    if m.as_loaded {
        lines.push(kv("perm", "from the file's headers"));
    } else if !m.access_known() {
        lines.push(kv("perm", "?: the core file does not say"));
    }
    if m.no_access() {
        return lines;
    }
    let parts = [(m.held, "in the core file"), (m.from_file, "from the mapped file"), (m.unknown(), "not known:")];
    for (i, (bytes, what)) in parts.into_iter().filter(|(bytes, _)| *bytes > 0).enumerate() {
        lines.push(kv(if i == 0 { "bytes" } else { "" }, format!("{} {what}", format_size_short(bytes))));
    }
    lines.extend(m.missing.as_deref().map(|why| kv("", why)));
    lines
}

/// Where the page at `page` is, in words.
pub(super) fn page_state(app: &App, page: u64) -> String {
    let Some(f) = app.view().residency().page(page) else { return "not scanned yet".to_string() };
    if f.has(PageFlags::GUARD) {
        return "guard page, no access".to_string();
    }
    let mut parts = Vec::new();
    if f.has(PageFlags::PRESENT) {
        parts.push(if f.has(PageFlags::ZERO) { "zero page" } else { "in RAM" });
    } else if f.has(PageFlags::SWAPPED) {
        parts.push("swapped out");
    } else {
        parts.push("not in RAM");
    }
    if f.has(PageFlags::FILE) {
        parts.push("file/shared");
    }
    if f.has(PageFlags::HUGE) {
        parts.push("huge page");
    }
    parts.join(", ")
}

/// Residency of the cursor's cell: its one mapped page, wherever in the
/// cell it lies, described exactly, or counts.
fn page_lines(app: &App, start: u64, end: u64) -> Vec<Line<'static>> {
    // Which pages were in RAM is in no core file. One writes nothing for pages
    // of zeros, though, and that says something of them.
    if let Some(core) = &app.core {
        let memory = app.memory.as_deref().filter(|_| end - start <= PAGE_SIZE && core.known_in(start, end) > 0);
        return match memory.and_then(|m| m.written(start, end)) {
            Some(parts) if parts.is_empty() => {
                vec![kv("page", "zeros: not in the core file"), kv("", "(never used, or a guard page)")]
            }
            _ => Vec::new(),
        };
    }
    let page_start = start - start % PAGE_SIZE;
    let page_end = end.next_multiple_of(PAGE_SIZE);
    let mapped = || app.view().overlapping(page_start, page_end);
    let Some(first) = mapped().next().map(|v| v.start.max(page_start)) else { return Vec::new() };
    let mapped_pages = mapped().map(|v| v.end.min(page_end) - v.start.max(page_start)).sum::<u64>() / PAGE_SIZE;
    if mapped_pages == 1 {
        return vec![kv("page", page_state(app, first))];
    }
    let c = app.view().residency().counts(page_start, page_end);
    if c.known == 0 {
        return vec![kv("pages", format!("{mapped_pages} mapped, not scanned yet"))];
    }
    let mut out = vec![kv("pages", format!("{}/{} in RAM", c.resident(), mapped_pages))];
    let mut extra = Vec::new();
    let states = [(c.swapped, "swapped"), (c.guard, "guard"), (c.zero, "zero"), (c.huge, "THP"), (c.file, "file")];
    for (n, label) in states {
        if n > 0 {
            extra.push(format!("{n} {label}"));
        }
    }
    if c.known < mapped_pages {
        extra.push(format!("{} not scanned yet", mapped_pages - c.known));
    }
    if !extra.is_empty() {
        out.push(kv("", extra.join(", ")));
    }
    out
}

/// The latest wrong free at an address in `[start, end)`, with the stacks of the
/// frees, for the inspector.
fn error_lines(app: &App, start: u64, end: u64, width: usize) -> Vec<Line<'static>> {
    let heap = app.view().heap();
    let Some(e) = settled_errors(heap, app.errors_now()).filter(|e| (start..end).contains(&e.addr)).last() else {
        return Vec::new();
    };
    let n = 6;
    let wrap = |s: String| -> String {
        if s.chars().count() > width.saturating_sub(10) && width > 20 {
            s.chars().take(width - 11).collect::<String>() + "…"
        } else {
            s
        }
    };
    let mut lines = vec![
        Line::styled(error_summary(e), ERROR),
        kv("by", format!("thread {} at +{:.3}s", e.tid, app.timeline.rel(e.ts_ns))),
        kv("", wrap(stack_line(heap, e.stack, n))),
    ];
    match &e.kind {
        HeapErrorKind::DoubleFree { first: Some(f) } => {
            lines.push(kv("before", format!("thread {} at +{:.3}s", f.tid, app.timeline.rel(f.ts_ns))));
            lines.push(kv("", wrap(stack_line(heap, f.stack, n))));
        }
        HeapErrorKind::DoubleFree { first: None } => {
            lines.push(Line::styled(
                "memlive no longer knows about the first free. Press B for the history of this address.",
                dim(),
            ));
        }
        HeapErrorKind::Inside { block, size, born_ns, tid, stack } => {
            // Nobody saw who allocated a block that a heap walk found, nor when.
            let from = match untraced(*stack) {
                true => String::new(),
                false => format!(" from thread {tid} at +{:.3}s", app.timeline.rel(*born_ns)),
            };
            lines.push(kv("block", format!("{block:#x}, {}{from}", format_size(*size))));
            lines.push(kv("", wrap(stack_line(heap, *stack, n))));
        }
        HeapErrorKind::NotABlock => {}
    }
    lines.push(Line::raw(""));
    lines
}
