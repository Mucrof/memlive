//! What is written around the cells of the view that shows only the memory in RAM
//! (`U`): what it shows and what it leaves out, and beside each group of cells what
//! its memory is used for and how much there is. [`crate::ui::map`] draws the cells.

use mlv_core::layout::Layout;
use mlv_core::packed::{Group, Packed, Use};
use mlv_core::units::{format_size, format_size_short};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};

use crate::app::App;
use crate::squares::SquareSize;
use crate::ui::fit::drop_to_fit;
use crate::ui::{addr_text, dim};

/// The columns of the names, left of the cells, and of the figures, right of them.
const NAMES: u16 = 13;
const FIGURES: u16 = 7;

/// The columns left of the cells, and those of a row of cells, in a map `width` columns
/// wide inside its border. A row is a whole number of cells of each size that the
/// screen has room for, so that it is as wide with each.
pub(super) fn gutter_and_columns(app: &App, width: u16) -> (u16, u16) {
    let largest =
        app.grid.room.map_or(SquareSize::Normal, |(columns, rows)| SquareSize::Eightfold.at_most(columns, rows));
    let columns = width.saturating_sub(NAMES + FIGURES);
    (NAMES, (columns - columns % largest.columns()).max(SquareSize::Normal.columns()))
}

/// What the view shows, for the map's border, as much of it as fits in `width` columns.
pub(super) fn title(app: &App, width: usize) -> String {
    let (total, _) = app.packed_sums();
    let size = format_size(app.grid.bytes_per_cell);
    let mut parts = vec![
        (0, format!(" {} · {} · {size} per cell", app.packed_name(), format_size_short(total))),
        (2, if app.grid.size.is_dense() { " · dense".to_string() } else { String::new() }),
        (1, " · U: whole address space".to_string()),
    ];
    drop_to_fit(&mut parts, width.saturating_sub(1), |parts| parts.iter().map(|(_, part)| part.chars().count()).sum());
    parts.into_iter().map(|(_, part)| part).collect::<String>() + " "
}

/// Says above the cells what memory they leave out and why, and what memory is only in
/// cells that other groups have more of.
pub(super) fn draw_left_out(buf: &mut Buffer, area: Rect, app: &App, layout: &Layout) {
    let (_, out) = app.packed_sums();
    let absent = [
        (3, out.absent, app.left_out()),
        (2, out.swapped, "swapped out"),
        (1, out.unread, "not scanned yet"),
        (2, out.huge_pool, "in the pool of huge pages, which RSS does not count"),
    ];
    let groups = layout.packed().map_or(&[][..], Packed::groups);
    let elsewhere = groups.iter().filter(|group| group.lines == 0);
    let elsewhere =
        elsewhere.map(|group| (4, format!("{} of {}", format_size_short(group.bytes), name(group.what, groups))));
    // Each with its rank: the first to go where there is no room for all has the highest.
    let mut parts: Vec<(u8, (bool, String))> = Vec::new();
    let absent = absent.into_iter().filter(|&(_, bytes, _)| bytes > 0);
    parts.extend(absent.map(|(rank, bytes, why)| (rank, (true, format!("{} {why}", format_size_short(bytes))))));
    parts.extend(elsewhere.map(|(rank, what)| (rank, (false, what))));
    let sentence = |parts: &[(u8, (bool, String))]| {
        let list = |lead: &str, left_out: bool| {
            let parts = parts.iter().filter(|(_, part)| part.0 == left_out).map(|(_, part)| part.1.as_str());
            let list = parts.collect::<Vec<_>>().join(", ");
            (!list.is_empty()).then(|| format!("{lead}: {list}"))
        };
        let lists = [list("not shown", true), list("in cells of other groups", false)];
        lists.into_iter().flatten().collect::<Vec<_>>().join(" · ")
    };
    let width = area.width.saturating_sub(1).into();
    drop_to_fit(&mut parts, width, |parts| sentence(parts).chars().count());
    buf.set_stringn(area.x, area.y, sentence(&parts), width, dim());
}

/// Why there are no cells at all.
pub(super) fn why_empty(app: &App) -> &'static str {
    match app.packed_sums() {
        _ if app.core.is_some() => "the core file has none of the program's memory (U: whole address space)",
        (_, out) if out.unread > 0 => "memlive has not found out yet what is in RAM (U: whole address space)",
        _ => "none of the program's memory is in RAM (U: whole address space)",
    }
}

/// Writes beside line `line`, on the row of the screen `area`, what its cells are used
/// for and how much there is: on the first line of each group, and on the first of the
/// screen (`top`). On the others, it writes the address `start` of the first cell. The
/// cursor is in the line if `here`.
pub(super) fn draw_names(
    buf: &mut Buffer,
    area: Rect,
    layout: &Layout,
    (line, start): (u64, u64),
    top: bool,
    here: bool,
) {
    let Some(packed) = layout.packed() else { return };
    let Some(group) = packed.group_of(line) else { return };
    let bright = Style::new().fg(Color::White).bold();
    if line > group.first_line && !top {
        let style = if here { bright } else { dim() };
        buf.set_string(area.x, area.y, addr_text(start, NAMES as usize - 1), style);
        return;
    }
    let style = if here { bright } else { Style::new() };
    buf.set_string(area.x, area.y, name(group.what, packed.groups()), style);
    let figure = format_size_short(group.bytes);
    let x = area.right().saturating_sub(figure.len() as u16 + 1);
    buf.set_string(x, area.y, figure, style);
}

/// What the memory of a group is used for, `groups` being all of them, in the room
/// that there is left of the cells.
fn name(what: Use, groups: &[Group]) -> &'static str {
    match what {
        Use::Heap => "heap",
        Use::ThreadHeap(_) => "thread heap",
        Use::ThreadHeaps => "thread heaps",
        Use::MoreHeap if groups.iter().any(|group| group.what == Use::Heap) => "more heap",
        Use::MoreHeap => "heap",
        Use::Program => "program+libs",
        Use::Stacks => "stacks",
        Use::Shared => "shared",
        Use::Files => "files",
        Use::Other => "other memory",
        Use::Memlive => "memlive",
    }
}
