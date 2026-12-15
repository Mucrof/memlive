//! The Mappings tab: the table of the address space's mappings.

use mlv_core::units::{addr_width, format_size_short};
use ratatui::Frame;
use ratatui::layout::{Constraint, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::Span;
use ratatui::widgets::{Cell, Row, Table, TableState};

use crate::app::App;
use crate::heapview::call_site_name;
use crate::palette::{kind_rgb, to_color};
use crate::ui::{clip, dim, table_block};

pub(super) fn draw_mappings(f: &mut Frame, area: Rect, app: &mut App) {
    let rows_visible = area.height.saturating_sub(3) as u64;
    app.grid.rows_visible = rows_visible.max(1);
    let aw = addr_width(app.view().vmas().next_back().map(|v| v.end - 1).unwrap_or(0));
    let total = app.view().vma_count();
    // Who made each mapping, where a tracer saw it and there is room
    // beside the names.
    let made = area.width >= MADE_BY_FROM && app.view().origins_in(0, u64::MAX).next().is_some();
    let rows: Vec<Row> = app
        .sorted_mappings()
        .into_iter()
        .map(|v| {
            let u = app.view().usage(v);
            let num =
                |f: fn(&mlv_core::VmaUsage) -> u64| u.map(|u| format_size_short(f(u))).unwrap_or_else(|| "-".into());
            let color = to_color(kind_rgb(v.kind), app.truecolor);
            let mut cells = vec![
                Cell::from(format!("{:0aw$x}", v.start)),
                Cell::from(format!("{:0aw$x}", v.end)),
                Cell::from(format_size_short(v.len())),
                Cell::from(v.perms.to_string()),
                Cell::from(Span::styled(v.kind.label(), Style::new().fg(color))),
                Cell::from(num(|u| u.rss)),
                Cell::from(num(|u| u.pss)),
                Cell::from(num(|u| u.swap)),
            ];
            if made {
                cells.push(Cell::from(made_by(app, v.start)));
            }
            cells.push(Cell::from(v.display_name().to_string()));
            Row::new(cells)
        })
        .collect();
    let aw16 = aw as u16;
    let mut widths = vec![
        Constraint::Length(aw16),
        Constraint::Length(aw16),
        Constraint::Length(7),
        Constraint::Length(4),
        Constraint::Length(14),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Length(7),
    ];
    let mut names = vec!["start", "end", "size", "perm", "kind", "RSS", "PSS", "swap"];
    if made {
        widths.push(Constraint::Length(MADE_BY_WIDTH as u16));
        names.push("made by");
    }
    widths.push(Constraint::Min(10));
    names.push("name");
    let header = Row::new(names).style(dim().bold());
    let title =
        format!(" mappings · {total} · sorted by {} (s) · Enter shows it on the map ", app.mappings.sort.label());
    let mut state = TableState::default().with_selected(Some(app.mappings.selected.min(total.saturating_sub(1))));
    *state.offset_mut() = app.mappings.selected.saturating_sub(rows_visible.saturating_sub(1) as usize);
    let table = Table::new(rows, widths)
        .header(header)
        .block(table_block(title))
        .row_highlight_style(Style::new().bg(Color::Indexed(237)).bold());
    f.render_stateful_widget(table, area, &mut state);
}

/// Width of the Mappings tab's "made by" column, and the narrowest tab
/// that has it.
const MADE_BY_WIDTH: usize = 26;

const MADE_BY_FROM: u16 = 140;

/// The function that made the memory at `addr` and its call, for the Mappings
/// tab: empty where no traced call did.
fn made_by(app: &App, addr: u64) -> String {
    let view = app.view();
    view.origin_at(addr)
        .map(|o| clip(&format!("{} {}", view.call_name(o), call_site_name(view, o.stack)), MADE_BY_WIDTH - 1))
        .unwrap_or_default()
}
