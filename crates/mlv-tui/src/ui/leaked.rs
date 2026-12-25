//! The blocks that leaked, as a leak scan found them, one to a row: first those that the
//! program lost, then those that leaked with them. The text that a block begins with
//! often tells what the program had it for.

use mlv_core::heap::StackId;
use mlv_core::leaks::text::BlockText;
use mlv_core::pointers::Reachability;
use mlv_core::units::{counted, format_size_short};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use crate::app::{App, FindingsView, NOT_IN_THE_CORE_FILE, not_searched};
use crate::heapview::{sees_calls, short_name, site_name, untraced};
use crate::lists::List;
use crate::ui::table::{Column, ListRow, Listing, Rest, draw_listing_with, rows_shown};
use crate::ui::{MIN_WIDTH_FOR_INSPECTOR, addr_text, address_digits, dim, fit};

/// The least that the column of sites gets.
const SITE: u16 = 12;

/// The list as `app` shows it.
struct Leaked<'a> {
    app: &'a App,
    view: &'a FindingsView,
    found: &'a Reachability,
    /// Digits of an address.
    digits: usize,
    /// Whether there is text in any of the blocks.
    has_texts: bool,
}

impl Leaked<'_> {
    /// Whether something leaked with the blocks that the program lost.
    fn has_others(&self) -> bool {
        self.found.unreachable.len() > self.found.with_them.len()
    }

    /// Which of the columns tell something in this list.
    fn told(&self) -> [bool; 6] {
        let is_traced = self.app.core.is_none() && sees_calls(self.app.live());
        // Nobody saw when a block was allocated that only a heap walk found.
        let has_ages = self.view.stacks.iter().any(|&stack| !untraced(stack));
        [true, true, self.has_others(), is_traced, has_ages, self.has_texts]
    }

    /// The site of the blocks allocated with `stack`, as the list names it.
    fn site(&self, stack: StackId) -> String {
        let site = site_name(self.app.live().heap(), stack);
        if untraced(stack) { site } else { short_name(&site).to_string() }
    }

    /// What the longest name of a site takes, up to `most`: the text has the rest.
    fn site_width(&self, most: u16) -> u16 {
        // Of so many, one is long, and to look at them all for each picture takes time.
        if self.view.stacks.len() > 200 {
            return most;
        }
        let widths = self.view.stacks.iter().map(|&stack| Line::from(self.site(stack)).width() as u16);
        widths.max().unwrap_or(0).clamp(SITE, most)
    }

    fn columns(&self, site: u16) -> Vec<Column> {
        let digits = self.digits as u16;
        let columns = [
            Column::new(0, "address", digits, digits),
            Column::new(0, "size", 7, 7),
            Column::new(3, "leaked with", 13, 13),
            Column::new(1, "site", site, SITE).marked(),
            Column::new(2, "age", 8, 8),
            Column::rest(4, "text", 14).marked(),
        ];
        columns.into_iter().zip(self.told()).filter_map(|(column, told)| told.then_some(column)).collect()
    }

    /// The row of the `i`th block.
    fn row(&self, i: usize) -> ListRow {
        let (start, end) = self.found.unreachable[i];
        let also = match self.found.with_them.get(i) {
            None => Line::styled("another block", dim()),
            Some(with_it) if with_it.blocks > 0 => Line::from(format!("{} more", format_size_short(with_it.bytes))),
            Some(_) => Line::default(),
        };
        let (site, age) = self.origin(start);
        let cells = [
            Line::styled(addr_text(start, self.digits), Style::new().fg(Color::White)),
            Line::from(format_size_short(end - start)),
            also,
            Line::from(site),
            Line::styled(age, dim()),
            self.found.texts.get(i).and_then(Option::as_ref).map(quoted).unwrap_or_default(),
        ];
        let cells = cells.into_iter().zip(self.told()).filter_map(|(cell, told)| told.then_some(cell)).collect();
        ListRow { cells, style: Style::new() }
    }

    /// Where the block at `start` was allocated, and how long ago.
    fn origin(&self, start: u64) -> (String, String) {
        let heap = self.app.live().heap();
        let Some((_, block)) = heap.at(start) else { return Default::default() };
        let site = self.site(block.stack);
        if untraced(block.stack) {
            return (site, String::new());
        }
        let now = self.app.timeline.within(self.app.live().last_ts_ns());
        let age = now.saturating_sub(block.born_ns) as f64 / 1e9;
        let digits = if age < 1e5 { 1 } else { 0 };
        (site, format!("{age:.digits$}s"))
    }

    /// What can be wrong in the list, and what is missing from it.
    fn notes(&self) -> Vec<Line<'static>> {
        let Reachability { unreachable, texts, left_out, .. } = self.found;
        let unknown = if self.app.core.is_some() { NOT_IN_THE_CORE_FILE } else { "in an unknown state" };
        let mut notes = Vec::new();
        // Where every block is pointed to, more pointers change nothing.
        if !unreachable.is_empty()
            && let Some(text) = not_searched(*left_out, unknown)
        {
            let text =
                format!(" {text}. If only that memory points to a block, the block is in this list but still in use.");
            notes.push(Line::styled(text, Style::new().fg(Color::Yellow)));
        }
        if unreachable.len() > texts.len() && !texts.is_empty() {
            let first = counted(texts.len() as u64, "block");
            notes.push(Line::raw(format!(" memlive only looked for text in the first {first} of this list.")));
        }
        notes
    }

    fn title(&self, keys: &str) -> String {
        let r = self.found;
        let bytes = |blocks: &[(u64, u64)]| format_size_short(blocks.iter().map(|(s, e)| e - s).sum());
        let (lost, others) = r.unreachable.split_at(r.with_them.len().min(r.unreachable.len()));
        let blocks = counted(r.blocks as u64, "block");
        let leaked = match others {
            [] => format!("nothing points to {} of {blocks} ({})", lost.len(), bytes(lost)),
            _ => format!(
                "the program lost {} of {blocks} ({}) · {} leaked with {}",
                lost.len(),
                bytes(lost),
                bytes(others),
                if lost.len() == 1 { "it" } else { "them" }
            ),
        };
        let stopped = match self.app.core {
            Some(_) => String::new(),
            None => format!(", program stopped for {:.1} ms", r.stopped_ns as f64 / 1e6),
        };
        format!(
            " leak scan · {leaked} · searched {} of data and {} of blocks{stopped} · {keys} ",
            format_size_short(r.root_bytes),
            format_size_short(r.block_bytes),
        )
    }
}

/// `text` as the list shows it: `"GET /orders/206 HTTP/1.1"`, or, where it begins behind
/// other data of the block, `+0x8 "customer-12"`.
fn quoted(text: &BlockText) -> Line<'static> {
    let place = if text.at == 0 { String::new() } else { format!("{:+#x} ", text.at) };
    Line::from(vec![Span::styled(place, dim()), Span::raw(format!("\"{}\"", text.text))])
}

pub(super) fn draw(f: &mut Frame, area: Rect, app: &App, view: &FindingsView, found: &Reachability) {
    let is_narrow = area.width < MIN_WIDTH_FOR_INSPECTOR;
    let (own, all) = address_digits(app.live());
    let list = Leaked { app, view, found, digits: if is_narrow { own } else { all }, has_texts: view.has_texts() };
    let mut notes = fit::indented(list.notes(), area.width.saturating_sub(2));
    // The list keeps a few rows on the smallest screen.
    notes.truncate(rows_shown(area.height, 0).saturating_sub(3));

    let (len, room) = (view.len(), rows_shown(area.height, notes.len()));
    let first = app.lists.borrow_mut().first_row(List::Findings, view.selected, room, len);
    let rows: Vec<ListRow> = (first..len.min(first + room)).map(|i| list.row(i)).collect();
    let more = len - first - rows.len();
    let keys = if view.is_empty() { "Esc: back" } else { "j k: select · Enter: go there · Esc: back" };
    let listing = Listing {
        title: list.title(keys),
        list: Some(List::Findings),
        columns: list.columns(list.site_width(if is_narrow { 16 } else { 28 })),
        rows,
        selected: Some(view.selected.saturating_sub(first)),
    };
    draw_listing_with(f, area, app, listing, Rest { notes, from: Some(first), more });
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use mlv_core::leaks::Held;
    use mlv_core::search::LeftOut;
    use mlv_core::{Body, Event, FrameName, Message, Source, SourceLine};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::app::{FindingsKind, FindingsState, Found, TargetSummary};
    use crate::spots::Spot;

    /// The rows of a screen `width` columns wide that shows the list, and the
    /// interface that drew it.
    fn drawn(found: Reachability, width: u16) -> (Vec<String>, App) {
        drawn_by(App::new(TargetSummary::default()), BTreeSet::new(), found, width)
    }

    /// As [`drawn`], by `app`, whose heap has blocks allocated with `stacks`.
    fn drawn_by(mut app: App, stacks: BTreeSet<StackId>, found: Reachability, width: u16) -> (Vec<String>, App) {
        let state = FindingsState::Done(Found::Leaks(found.clone()));
        app.findings = Some(FindingsView { what: FindingsKind::Leaks, state, selected: 0, stacks });
        let mut term = Terminal::new(TestBackend::new(width, 12)).unwrap();
        term.draw(|f| draw(f, f.area(), &app, app.findings.as_ref().unwrap(), &found)).unwrap();
        let buf = term.backend().buffer();
        let row = |y| (1..width - 1).map(|x| buf[(x, y)].symbol()).collect::<String>();
        ((0..12).map(row).collect(), app)
    }

    /// The program lost two blocks, and two others leaked with the first of them.
    fn found() -> Reachability {
        let text = |at, text: &str| Some(BlockText { at, text: text.into() });
        Reachability {
            unreachable: vec![(0x7000, 0x7010), (0x9000, 0x9b54), (0x5000, 0x5a00), (0x6000, 0x6d70)],
            with_them: vec![Held { bytes: 6000, blocks: 2 }, Held::default()],
            texts: vec![None, text(0, "GET /orders/206 HTTP/1.1"), text(8, "customer-12"), None],
            blocks: 9,
            ..Reachability::default()
        }
    }

    /// The text is what gives way on a narrow screen.
    #[test]
    fn the_blocks_that_were_lost_come_with_what_leaked_with_them() {
        let (rows, app) = drawn(found(), 100);
        assert!(rows[0].contains("the program lost 2 of 9 blocks (2.8K) · 5.9K leaked with them"), "{rows:#?}");
        let table = |rows: &[String]| -> Vec<String> {
            let row = |row: &String| row.trim().trim_start_matches('0').to_string();
            rows[2..6].iter().map(row).collect()
        };
        let expected = [
            "7000 16B     5.9K more",
            "9000 2.8K                  \"GET /orders/206 HTTP/1.1\"",
            "5000 2.5K    another block +0x8 \"customer-12\"",
            "6000 3.4K    another block",
        ];
        assert_eq!(table(&rows), expected);
        let row_at = |y| app.spots.borrow().at(5, y).map(|(_, spot)| spot);
        assert_eq!([2, 5].map(row_at), [0, 3].map(|i| Some(Spot::Row(List::Findings, i))));
        let mut large = found();
        large.with_them[0].bytes = 1_048_473;
        let (rows, _) = drawn(large, 60);
        assert_eq!(
            table(&rows)[..2],
            ["7000 16B     1023.9K more", "9000 2.8K                  \"GET /orders/206 HTTP/…"]
        );
        assert!(!rows.iter().any(|row| row.contains("site")), "nobody saw where: {rows:#?}");
    }

    /// The names of functions take the room that the longest of them needs, up to a limit,
    /// and the text gets the rest.
    #[test]
    fn short_names_leave_the_text_more_room() {
        let request = r#""GET /orders/206 HTTP/1.1""#;
        let texts = |function: &str| {
            let name = SourceLine { function: function.into(), file: None, line: 7 };
            let by = |ts, body| Event { ts_ns: ts, tid: 1, src: Source::Agent, body };
            let mut app = App::new(TargetSummary::default());
            app.ingest(Message::Events(vec![
                by(1, Body::HeapTraced { from_start: true }),
                by(1, Body::Stack { id: 1, frames: vec![0x40_1000], cut: false }),
                by(1, Body::StackNames { id: 1, names: vec![FrameName::new(vec![name]).unwrap()] }),
                by(2, Body::Alloc { addr: 0x9000, size: 0xb54, stack: 1 }),
            ]));
            let rows = drawn_by(app, BTreeSet::from([1]), found(), 100).0;
            let row = rows.into_iter().find(|row| row.contains("GET")).expect("the block has a text");
            row.split_whitespace().skip(2).collect::<Vec<_>>().join(" ")
        };
        assert_eq!(texts("read_request"), format!("read_request 0.0s {request}"));
        let long = texts("read_one_request_of_a_customer_from_the_network");
        assert_eq!(long, "read_one_request_of_a_custo… 0.0s \"GET /orders/206 HTTP/1.…");
    }

    /// Why a block in the list may be in use, and which blocks memlive did not read, is
    /// said under the list.
    #[test]
    fn what_the_list_lacks_is_said_below_it() {
        let left_out = LeftOut { swapped: 3 << 20, ..LeftOut::default() };
        let said = |found| drawn(found, 80).0[1..].iter().map(|r| r.trim()).collect::<Vec<_>>().join(" ");
        let text = said(Reachability { left_out, ..found() });
        assert!(text.contains("swapped out. If only that memory points to a block, the block is in this"), "{text}");
        assert!(!text.contains("looked for text"), "{text}");
        let nothing = said(Reachability { left_out, ..Reachability::default() });
        assert!(!nothing.contains("did not search"), "{nothing}");
        // Also where the first blocks have none, and so the list has no column for it.
        for (looked_at, column) in [(1, false), (2, true)] {
            let mut some = found();
            some.texts.truncate(looked_at);
            let first = counted(looked_at as u64, "block");
            let note = format!("memlive only looked for text in the first {first} of this list.");
            let text = said(some);
            assert!(text.contains(&note), "{text}");
            assert_eq!(text.contains("leaked with   text"), column, "{text}");
        }
    }
}
