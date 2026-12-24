//! The tables of the tabs. Where the screen is too narrow for every column,
//! a table leaves out whole columns, the least useful first, and gives what
//! they say of the selected row on its bottom border. Squeezed instead, a
//! column cuts the last digits off its numbers, and a number cut short
//! reads as another number.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, TableState};

use crate::app::{App, Order};
use crate::lists::List;
use crate::spots::Spot;
use crate::ui::fit::{cut_marked, drop_until, joined, numbers_whole};
use crate::ui::{MIN_WIDTH_FOR_INSPECTOR, dim, names, note_rows, table_block};

/// A column of a table.
pub(super) struct Column {
    /// Which columns go first, as in [`drop_until`]: one of rank 0 stays.
    rank: u8,
    pub(super) title: &'static str,
    width: Constraint,
    /// What its longest value takes. The table squeezes a column down to
    /// this before it leaves any out.
    needs: u16,
    /// What its title takes too, or a name that can be recognized. Once some
    /// columns are left out, the others have at least this.
    wants: u16,
    /// Whatever is cut in it ends with an ellipsis, a name too.
    marked: bool,
    /// Its names are cut where they still differ from each other.
    names: bool,
    /// The order that a click on its title gives the list.
    order: Option<Order>,
}

impl Column {
    /// A column of `width`, whose longest value takes `needs`.
    pub(super) fn new(rank: u8, title: &'static str, width: u16, needs: u16) -> Self {
        let wants = needs.max(title.chars().count() as u16);
        Self { rank, title, width: Constraint::Length(width), needs, wants, marked: false, names: false, order: None }
    }

    /// A column that takes what the others leave, at least `least`.
    pub(super) fn rest(rank: u8, title: &'static str, least: u16) -> Self {
        Self { width: Constraint::Min(least), ..Self::new(rank, title, least, least) }
    }

    /// The column of names, which takes what the others leave, at least
    /// `least`, and reads well from `wants` on. Those that have no room are cut
    /// where they still differ ([`names::apart`]).
    pub(super) fn names(title: &'static str, least: u16, wants: u16) -> Self {
        let width = Constraint::Min(least);
        Self { rank: 0, title, width, needs: least, wants, marked: false, names: true, order: None }
    }

    /// The same column, where a name is cut at its end, and says so as a number
    /// does: its values end with what tells them apart, as a line number.
    pub(super) fn marked(self) -> Self {
        Self { marked: true, names: false, ..self }
    }

    /// The same column, by which the list can be sorted.
    pub(super) fn sorts(self, order: Order) -> Self {
        Self { order: Some(order), ..self }
    }
}

/// A row: what it says in each column, and its style.
pub(super) struct ListRow {
    pub cells: Vec<Line<'static>>,
    pub style: Style,
}

/// A table of a tab.
pub(super) struct Listing {
    pub title: String,
    /// The list it shows, in which one can select a row.
    pub list: Option<List>,
    pub columns: Vec<Column>,
    pub rows: Vec<ListRow>,
    /// The selected row, in a table that has one; past the end, the last one.
    pub selected: Option<usize>,
}

/// What a table has besides the rows it is given.
#[derive(Default)]
pub(super) struct Rest {
    /// Lines under the rows, inside the border.
    pub notes: Vec<Line<'static>>,
    /// Where in the list the rows given begin, if they are only those that
    /// there is room for.
    pub from: Option<usize>,
    /// Rows that come after them, for the border to count.
    pub more: usize,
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

/// How many `rows` there is no room for, and the columns that are not
/// `shown`, for the border under a table in which no row is selected, in
/// `width` columns: "not shown: 3 rows · blocks · free".
fn not_shown(rows: usize, columns: &[Column], shown: &[(usize, u16)], width: usize) -> Option<Line<'static>> {
    let is_shown = |i: usize| shown.iter().any(|&(s, _)| s == i);
    let titles = columns.iter().enumerate().filter(|&(i, c)| !is_shown(i) && c.rank != EMPTY);
    let titles = titles.map(|(_, c)| (c.rank, vec![Span::styled(c.title, dim())]));
    let rows = match rows {
        0 => None,
        1 => Some((1, vec![Span::raw("1 row")])),
        n => Some((1, vec![Span::raw(format!("{n} rows"))])),
    };
    joined(" not shown: ", rows.into_iter().chain(titles).collect(), width)
}

/// What `row` says in the columns that are not `shown`, for the border under
/// the table, in `width` columns: "selected: frees 47233 · seen for 29.7s".
fn left_out(columns: &[Column], shown: &[(usize, u16)], row: &ListRow, width: usize) -> Option<Line<'static>> {
    let is_shown = |i: usize| shown.iter().any(|&(s, _)| s == i);
    let parts = (columns.iter().zip(&row.cells).enumerate())
        .filter(|&(i, (_, value))| !is_shown(i) && value.width() > 0)
        .map(|(_, (column, value))| {
            let title = Span::styled(format!("{} ", column.title), dim());
            (column.rank, std::iter::once(title).chain(value.spans.iter().cloned()).collect())
        })
        .collect();
    joined(" selected: ", parts, width)
}

/// The rows that a table `height` rows high has room for, between its header
/// and the bottom border, over so many `notes`.
pub(super) fn rows_shown(height: u16, notes: usize) -> usize {
    (height.saturating_sub(3) as usize).saturating_sub(notes)
}

/// Where a table was drawn, for what its caller notes of it.
pub(super) struct Places {
    /// The rows there is room for, and the first one drawn.
    area: Rect,
    pub first: usize,
    /// The columns drawn, each with where it begins and its width.
    columns: Vec<(usize, u16, u16)>,
}

impl Places {
    /// What the rows on the screen stand for, of what all `rows` do.
    pub(super) fn drawn<'a, T>(&self, rows: &'a [T]) -> &'a [T] {
        let rows = rows.get(self.first..).unwrap_or_default();
        &rows[..rows.len().min(self.area.height as usize)]
    }

    /// Where `column` is in `row`, if both are drawn.
    pub(super) fn cell(&self, row: usize, column: usize) -> Option<Rect> {
        let &(_, x, width) = self.columns.iter().find(|&&(i, ..)| i == column)?;
        let y = self.area.y + u16::try_from(row.checked_sub(self.first)?).ok()?;
        Some(Rect { x, y, width, height: 1 }.intersection(self.area)).filter(|cell| !cell.is_empty())
    }
}

pub(super) fn draw_listing(f: &mut Frame, area: Rect, app: &App, listing: Listing) -> Places {
    draw_listing_with(f, area, app, listing, Rest::default())
}

pub(super) fn draw_listing_with(f: &mut Frame, area: Rect, app: &App, listing: Listing, rest: Rest) -> Places {
    let Listing { title, list, mut columns, mut rows, selected } = listing;
    let Rest { notes, from, more } = rest;
    let width = area.width.saturating_sub(2);
    for (i, column) in columns.iter_mut().enumerate() {
        // Nothing in it can be cut, and nothing is lost without it.
        if column.rank > 0 && !rows.is_empty() && rows.iter().all(|r| r.cells[i].width() == 0) {
            (column.rank, column.needs) = (EMPTY, 0);
        }
    }
    let shown = shown(&columns, width);
    let selected = selected.map(|selected| selected.min(rows.len().saturating_sub(1)));
    let visible = rows_shown(area.height, notes.len());
    let mut block = table_block(title, area.width);
    let under = match selected {
        Some(selected) => rows.get(selected).and_then(|r| left_out(&columns, &shown, r, width as usize)),
        // A wide terminal's table says it only once columns are left out, or if
        // it was not given all rows.
        None if f.area().width < MIN_WIDTH_FOR_INSPECTOR || shown.len() < columns.len() || more > 0 => {
            not_shown(rows.len().saturating_sub(visible) + more, &columns, &shown, width as usize)
        }
        None => None,
    };
    if let Some(line) = under {
        block = block.title_bottom(line);
    }
    for &(i, width) in shown.iter().filter(|&&(i, _)| columns[i].names) {
        cut_names(rows.iter_mut().map(|row| &mut row.cells[i]), width.into());
    }
    let cells = |row: &mut ListRow| -> Vec<Cell<'static>> {
        let cell = |&(i, width): &(usize, u16)| {
            let value = std::mem::take(&mut row.cells[i]);
            if columns[i].marked { cut_marked(value, width as usize) } else { numbers_whole(value, width as usize) }
        };
        shown.iter().map(cell).map(Cell::from).collect()
    };
    // What a title adds in parentheses stands whole or not at all.
    let heading = |&(i, width): &(usize, u16)| match columns[i].title {
        title if title.chars().count() <= usize::from(width) => title,
        title => title.split(" (").next().unwrap_or(title),
    };
    let table = Table::new(
        rows.iter_mut().map(|row| Row::new(cells(row)).style(row.style)).collect::<Vec<_>>(),
        shown.iter().map(|&(_, width)| Constraint::Length(width)),
    )
    .header(Row::new(shown.iter().map(heading)).style(dim().bold()))
    .row_highlight_style(Style::new().bg(Color::Indexed(237)).bold());
    let first = match (list, selected, from) {
        (Some(list), Some(selected), None) => app.lists.borrow_mut().first_row(list, selected, visible, rows.len()),
        _ => 0,
    };
    let mut state = TableState::default().with_offset(first).with_selected(selected);
    let heights = [Constraint::Min(0), Constraint::Length(notes.len() as u16)];
    let [with_titles, under] = Layout::vertical(heights).areas(block.inner(area));
    let [titles, below_titles] = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(with_titles);
    let mut places = Places { area: below_titles, first, columns: Vec::new() };
    let mut x = titles.x;
    for &(i, width) in &shown {
        if let Some(order) = columns[i].order {
            app.note(Rect { x, width, ..titles }.intersection(titles), Spot::Order(order));
        }
        places.columns.push((i, x, width));
        x += width + 1;
    }
    if let Some(list) = list {
        let from = from.unwrap_or(0);
        note_rows(app, below_titles, list, from + first..from + rows.len());
    }
    f.render_widget(block, area);
    f.render_stateful_widget(table, with_titles, &mut state);
    f.render_widget(Paragraph::new(notes), under);
    places
}

/// Cuts the names in `cells` to `width` columns (see [`names::apart`]). The
/// name of a cell is its widest span. What stands beside it, a mark or a count,
/// keeps its room unless that takes most of the columns.
fn cut_names<'a>(cells: impl Iterator<Item = &'a mut Line<'static>>, width: usize) {
    // No text takes more columns than bytes.
    let long = |cell: &&mut Line| cell.spans.iter().map(|s| s.content.len()).sum::<usize>() > width;
    let mut named: Vec<(&mut Span<'static>, usize)> = Vec::new();
    for cell in cells.filter(long) {
        let whole = cell.width();
        let Some(name) = cell.spans.iter().map(Span::width).max().filter(|_| whole > width) else { continue };
        let room = width.saturating_sub(whole - name);
        if room < width / 2 {
            *cell = cut_marked(std::mem::take(cell), width);
        } else if let Some(span) = cell.spans.iter_mut().find(|span| span.width() == name) {
            named.push((span, room));
        }
    }
    let cut = names::apart(&named.iter().map(|(name, room)| (&*name.content, *room)).collect::<Vec<_>>());
    for ((name, _), text) in named.into_iter().zip(cut) {
        name.content = text.into();
    }
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::app::TargetSummary;

    /// The header and the bottom border of a table `width` columns wide, with
    /// its second row selected.
    fn drawn(width: u16) -> (String, String) {
        drawn_with(Some(1), width, 6)
    }

    fn drawn_with(selected: Option<usize>, width: u16, height: u16) -> (String, String) {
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
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        let app = App::new(TargetSummary::default());
        let listing = Listing { title: String::new(), list: None, columns, rows, selected };
        term.draw(|f| drop(draw_listing(f, f.area(), &app, listing))).unwrap();
        let buf = term.backend().buffer();
        let line = |y| (0..width).map(|x| buf[(x, y)].symbol()).collect::<String>();
        (line(1).trim_matches(['│', ' ']).to_string(), line(height - 1).trim_matches(['└', '─', '┘', ' ']).to_string())
    }

    #[test]
    fn a_column_without_values_goes_first_and_the_border_says_the_others() {
        assert_eq!(drawn(38), ("name       never set least   more".into(), "".into()));
        assert_eq!(drawn(35), ("name     never se least   more".into(), "".into()), "squeezed: no value is cut");
        assert_eq!(drawn(28), ("name       least   more".into(), "".into()), "no row has a value there");
        assert_eq!(drawn(22), ("name       more".into(), "selected: least 8K".into()));
        assert_eq!(drawn(12), ("name".into(), "".into()), "no room to say it");
        assert_eq!(drawn_with(None, 22, 6), ("name       more".into(), "not shown: least".into()));
        assert_eq!(drawn_with(None, 30, 5), ("name       least   more".into(), "not shown: 1 row".into()));
        assert_eq!(drawn_with(None, 29, 4), ("name       least   more".into(), "not shown: 2 rows".into()));
    }
}
