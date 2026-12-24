//! The Mappings tab: the table of the address space's mappings.

use mlv_core::units::format_size_short;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::app::{App, Order, SortKey};
use crate::heapview::call_site_name;
use crate::lists::List;
use crate::palette::{kind_rgb, to_color};
use crate::ui::table::{Column, ListRow, Listing, Rest, draw_listing_with, shows_all};
use crate::ui::{MIN_WIDTH_FOR_INSPECTOR, addr_text, address_digits, mapping_name, names};

/// The columns, with addresses of `digits`, and with who made each mapping
/// if `made`.
fn columns(digits: usize, made: bool) -> Vec<Column> {
    let (digits, by) = (digits as u16, Order::Mappings);
    let mut columns = vec![
        Column::new(0, "start", digits, digits).sorts(by(SortKey::Address)),
        Column::new(3, "end", digits, digits).sorts(by(SortKey::Address)),
        Column::new(0, "size", 7, 7).sorts(by(SortKey::Size)),
        Column::new(0, "perm", 4, 4),
        Column::new(0, "kind", 14, 13),
        Column::new(0, "RSS", 7, 7).sorts(by(SortKey::Rss)),
        Column::new(1, "PSS", 7, 7),
        Column::new(2, "swap", 7, 7).sorts(by(SortKey::Swap)),
    ];
    if made {
        columns.push(Column::new(4, "made by", MADE_BY_WIDTH as u16, MADE_BY_WIDTH as u16));
    }
    columns.push(Column::names("name", 10, 20));
    columns
}

/// The mappings. A program can have a great many, so only the rows on the screen are
/// made.
pub(super) fn draw_mappings(f: &mut Frame, area: Rect, app: &mut App) {
    let rows_visible = area.height.saturating_sub(3).max(1) as usize;
    app.grid.rows_visible = rows_visible as u64;
    let total = app.view().vma_count();
    // Who made each mapping, where a tracer saw it and there is room
    // beside the names.
    let made = area.width >= MADE_BY_FROM && app.view().vmas().any(|v| app.view().origin_at(v.start).is_some());
    // Short addresses, before any column is left out.
    let (own, all) = address_digits(app.view());
    let digits = if shows_all(&columns(all, made), area.width.saturating_sub(2)) { all } else { own };
    let mappings = app.sorted_mappings();
    let selected = app.mappings.selected;
    // One that grew downwards, as a stack does, begins below where it did.
    let find = |start: &u64| mappings.iter().position(|v| (v.start..v.end).contains(start));
    let row = app.mappings.chosen.row_now(selected, find);
    let highlighted = row.min(total.saturating_sub(1));
    let first = app.lists.borrow_mut().first_row(List::Mappings, highlighted, rows_visible, total);
    let on_screen = &mappings[first..total.min(first + rows_visible)];
    let arenas = app.view().arenas();
    let rows: Vec<ListRow> = on_screen
        .iter()
        .map(|&v| {
            let u = app.view().usage(v);
            let num =
                |f: fn(&mlv_core::VmaUsage) -> u64| u.map(|u| format_size_short(f(u))).unwrap_or_else(|| "-".into());
            let kind = arenas.kind_of(v);
            let color = to_color(kind_rgb(kind), app.truecolor);
            let mut cells = vec![
                Line::from(addr_text(v.start, digits)),
                Line::from(addr_text(v.end, digits)),
                Line::from(format_size_short(v.len())),
                Line::from(v.perms.to_string()),
                Line::from(Span::styled(arenas.label_of(v), Style::new().fg(color))),
                Line::from(num(|u| u.rss)),
                Line::from(num(|u| u.pss)),
                Line::from(num(|u| u.swap)),
            ];
            if made {
                // A blank keeps the column, also while nothing on the screen has a value in it.
                cells.push(Line::from(made_by(app, v.start).unwrap_or_else(|| " ".into())));
            }
            cells.push(Line::from(mapping_name(v, area.width < MIN_WIDTH_FOR_INSPECTOR).to_string()));
            ListRow { cells, style: Style::new() }
        })
        .collect();
    let title = format!(" mappings · {total} · sorted by {} (s) · Enter: show on map ", app.mappings.sort.label());
    let (list, selected_row) = (Some(List::Mappings), Some(highlighted - first));
    let listing = Listing { title, list, columns: columns(digits, made), rows, selected: selected_row };
    draw_listing_with(f, area, app, listing, Rest { from: Some(first), ..Rest::default() });
    let drawn = on_screen.iter().map(|v| v.start).collect();
    app.mappings.chosen.note(selected, row, first, drawn);
    app.mappings.selected = row;
}

/// Width of the Mappings tab's "made by" column, and the narrowest tab
/// that has it.
const MADE_BY_WIDTH: usize = 26;

const MADE_BY_FROM: u16 = 140;

/// The function that made the memory at `addr` and its call, for the Mappings
/// tab: none where no traced call did.
fn made_by(app: &App, addr: u64) -> Option<String> {
    let view = app.view();
    view.origin_at(addr).map(|o| {
        let call = format!("{} ", view.call_name(o));
        let room = (MADE_BY_WIDTH - 1).saturating_sub(call.len());
        call + &names::short(&call_site_name(view, o.stack), room)
    })
}
