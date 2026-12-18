//! The tables of the tabs. Where the screen is too narrow for every column,
//! a table leaves out whole columns, the least useful first, and gives what
//! they say of the selected row on its bottom border. Squeezed instead, a
//! column cuts the last digits off its numbers, and a number cut short
//! reads as another number.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Row, Table, TableState};

use crate::ui::fit::{drop_to_fit, drop_until};
use crate::ui::{dim, table_block};

/// A column of a table.
pub(super) struct Column {
    /// Which columns go first, as in [`drop_until`]: one of rank 0 stays.
    rank: u8,
    title: &'static str,
    width: Constraint,
    /// What its longest value takes. The table squeezes a column down to
    /// this before it leaves any out.
    needs: u16,
    /// What its title takes too, or a name that can be recognized. Once some
    /// columns are left out, the others have at least this.
    wants: u16,
}

impl Column {
    /// A column of `width`, whose longest value takes `needs`.
    pub(super) fn new(rank: u8, title: &'static str, width: u16, needs: u16) -> Self {
        let wants = needs.max(title.chars().count() as u16);
        Self { rank, title, width: Constraint::Length(width), needs, wants }
    }

    /// The column of names, which takes what the others leave, at least
    /// `least`, and reads well from `wants` on.
    pub(super) fn names(title: &'static str, least: u16, wants: u16) -> Self {
        Self { rank: 0, title, width: Constraint::Min(least), needs: least, wants }
    }
}

/// A row: what it says in each column, and its style.
pub(super) struct ListRow {
    pub cells: Vec<Line<'static>>,
    pub style: Style,
}

/// A table one row of which is selected.
pub(super) struct Listing {
    pub title: String,
    pub columns: Vec<Column>,
    pub rows: Vec<ListRow>,
    /// The selected row; past the end, the last one.
    pub selected: usize,
}

/// The rank of a column without a value in any row, which tells nothing.
const EMPTY: u8 = u8::MAX;

/// What each of `columns` gets in a table `width` columns wide inside its
/// border. Columns that do not fit are squeezed, the widest first. Which of
/// them keeps an odd column differs from one run of memlive to the next,
/// since the layout's solver takes any of the best answers. So a table goes
/// by one answer, and gives the widget the widths in it.
fn shares<'a>(columns: impl Iterator<Item = &'a Column>, width: u16) -> Vec<u16> {
    let given = Layout::horizontal(columns.map(|c| c.width)).spacing(1).split(Rect::new(0, 0, width, 1));
    given.iter().map(|g| g.width).collect()
}

/// Whether a table `width` columns wide inside its border shows every value
/// of `columns` whole.
pub(super) fn shows_all(columns: &[Column], width: u16) -> bool {
    shares(columns.iter(), width).iter().zip(columns).all(|(&w, c)| w >= c.needs)
}

/// Which of `columns` a table `width` columns wide inside its border shows,
/// and the width of each.
fn shown(columns: &[Column], width: u16) -> Vec<(usize, u16)> {
    let mut kept: Vec<(u8, usize)> = columns.iter().enumerate().map(|(i, c)| (c.rank, i)).collect();
    let mut widths = shares(columns.iter(), width);
    if widths.iter().zip(columns).any(|(&w, c)| w < c.needs) {
        drop_until(&mut kept, |kept| {
            widths = shares(kept.iter().map(|&(_, i)| &columns[i]), width);
            widths.iter().zip(kept).all(|(&w, &(_, i))| w >= columns[i].wants)
        });
    }
    kept.into_iter().map(|(_, i)| i).zip(widths).collect()
}

/// What `row` says in the columns that are not `shown`, for the border under
/// the table, in `width` columns: "selected: frees 47233 · seen for 29.7s".
fn left_out(columns: &[Column], shown: &[(usize, u16)], row: &ListRow, width: usize) -> Option<Line<'static>> {
    let is_shown = |i: usize| shown.iter().any(|&(s, _)| s == i);
    let mut parts: Vec<(u8, Vec<Span>)> = (columns.iter().zip(&row.cells).enumerate())
        .filter(|&(i, (_, value))| !is_shown(i) && value.width() > 0)
        .map(|(_, (column, value))| {
            let title = Span::styled(format!("{} ", column.title), dim());
            (column.rank, std::iter::once(title).chain(value.spans.iter().cloned()).collect())
        })
        .collect();
    const LEAD: &str = " selected: ";
    let wide = |parts: &[(u8, Vec<Span>)]| {
        let text: usize = parts.iter().flat_map(|(_, spans)| spans).map(Span::width).sum();
        LEAD.len() + text + 3 * parts.len().saturating_sub(1) + 1
    };
    drop_to_fit(&mut parts, width, wide);
    if parts.is_empty() || wide(&parts) > width {
        return None;
    }
    // The border's own color would be too dark to read.
    let mut line = Line::styled("", Style::new().fg(Color::Reset));
    for (i, (_, spans)) in parts.into_iter().enumerate() {
        line.push_span(Span::styled(if i == 0 { LEAD } else { " · " }, dim()));
        line.extend(spans);
    }
    line.push_span(Span::raw(" "));
    Some(line)
}

pub(super) fn draw_listing(f: &mut Frame, area: Rect, listing: Listing) {
    let Listing { title, mut columns, mut rows, selected } = listing;
    let width = area.width.saturating_sub(2);
    for (i, column) in columns.iter_mut().enumerate() {
        // Nothing in it can be cut, and nothing is lost without it.
        if column.rank > 0 && !rows.is_empty() && rows.iter().all(|r| r.cells[i].width() == 0) {
            (column.rank, column.needs) = (EMPTY, 0);
        }
    }
    let shown = shown(&columns, width);
    let selected = selected.min(rows.len().saturating_sub(1));
    let mut block = table_block(title);
    if let Some(line) = rows.get(selected).and_then(|r| left_out(&columns, &shown, r, width as usize)) {
        block = block.title_bottom(line);
    }
    let cells = |row: &mut ListRow| -> Vec<Cell<'static>> {
        shown.iter().map(|&(i, _)| Cell::from(std::mem::take(&mut row.cells[i]))).collect()
    };
    let table = Table::new(
        rows.iter_mut().map(|row| Row::new(cells(row)).style(row.style)).collect::<Vec<_>>(),
        shown.iter().map(|&(_, width)| Constraint::Length(width)),
    )
    .header(Row::new(shown.iter().map(|&(i, _)| columns[i].title)).style(dim().bold()))
    .block(block)
    .row_highlight_style(Style::new().bg(Color::Indexed(237)).bold());
    // The rows between the header and the bottom border, the selected one the
    // last of them at most.
    let visible = area.height.saturating_sub(3) as usize;
    let mut state = TableState::default()
        .with_offset(selected.saturating_sub(visible.saturating_sub(1)))
        .with_selected(Some(selected));
    f.render_stateful_widget(table, area, &mut state);
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;

    /// The header and the bottom border of a table `width` columns wide.
    fn drawn(width: u16) -> (String, String) {
        let columns = vec![
            Column::new(0, "name", 10, 8),
            Column::new(1, "never set", 9, 7),
            Column::new(3, "least", 7, 7),
            Column::new(2, "more", 7, 7),
        ];
        let row = |name: &str, least: &str| ListRow {
            cells: vec![name.to_string().into(), "".into(), least.to_string().into(), "1023.9K".into()],
            style: Style::new(),
        };
        let rows = vec![row("first", ""), row("second", "8K"), row("third", "")];
        let mut term = Terminal::new(TestBackend::new(width, 6)).unwrap();
        term.draw(|f| draw_listing(f, f.area(), Listing { title: String::new(), columns, rows, selected: 1 })).unwrap();
        let buf = term.backend().buffer();
        let line = |y| (0..width).map(|x| buf[(x, y)].symbol()).collect::<String>();
        (line(1).trim_matches(['│', ' ']).to_string(), line(5).trim_matches(['└', '─', '┘', ' ']).to_string())
    }

    #[test]
    fn a_column_without_values_goes_first_and_the_border_says_the_others() {
        assert_eq!(drawn(38), ("name       never set least   more".into(), "".into()));
        assert_eq!(drawn(35), ("name     never se least   more".into(), "".into()), "squeezed: no value is cut");
        assert_eq!(drawn(28), ("name       least   more".into(), "".into()), "no row has a value there");
        assert_eq!(drawn(22), ("name       more".into(), "selected: least 8K".into()));
        assert_eq!(drawn(12), ("name".into(), "".into()), "no room to say it");
    }
}
