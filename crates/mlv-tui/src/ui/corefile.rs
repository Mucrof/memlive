//! What a core file's session draws of its own: the panel that says what ended
//! the program, in the timeline's place; the tables of its mappings and
//! threads, whose columns are what a core file tells; the threads' call stacks
//! and registers; and whose frame the inspector's cursor is in.

use mlv_core::units::format_size_short;
use ratatui::Frame;
use ratatui::crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::{App, Order, SortKey};
use crate::corestack::{CoreFrame, StackRow, rounds_text};
use crate::coreview::{CoreThread, CoreView};
use crate::lists::List;
use crate::palette::{kind_rgb, to_color};
use crate::spots::Spot;
use crate::ui::fit::{indented, wrapped};
use crate::ui::table::{Column, ListRow, Listing, Rest, draw_listing_with, rows_shown, shows_all};
use crate::ui::{
    MIN_WIDTH_FOR_INSPECTOR, addr_text, address_digits, clip, dim, mapping_name, table_block, thread_label,
};

/// What no core file holds, whoever wrote it.
pub(super) const NEVER_HELD: &str =
    "A core file never says which pages were in RAM, what the threads were called, or who allocated a block and when.";

/// In place of what only a walk of the heap tells.
pub(super) const NOT_WALKED: &str =
    "memlive is still reading the heap in this core file, or could not read it. The Help tab says why.";

/// Columns that the hint takes that there is more to say.
const MORE: usize = " (and 9 more: ?)".len();

/// Rows of the panel on a tall terminal of size `area`: as many as it has lines,
/// at least the timeline's that it takes the place of, and at most a fifth of
/// the screen.
pub(super) fn panel_rows(app: &App, core: &CoreView, area: Rect) -> u16 {
    let (lines, _) = panel_lines(app, core, area.width.saturating_sub(3) as usize, usize::MAX);
    (lines.len() as u16 + 2).clamp(6, (area.height / 5).max(6))
}

/// The panel's lines, each of at most `width` columns where it can be told in
/// fewer words, if it has room for `rows` of them: what happened, then what the
/// file lacks. They end with what goes without saying, and the number is that of
/// the lines before.
fn panel_lines(app: &App, core: &CoreView, width: usize, rows: usize) -> (Vec<(String, Style)>, usize) {
    let story = match rows {
        0..=2 => {
            let story = app.short_core_story(core, width);
            // The end of the second line says that there is more, where there is.
            let more = story.len() + core.missing.len() > rows;
            if more { app.short_core_story(core, width.saturating_sub(MORE)) } else { story }
        }
        _ => app.core_story(core, width),
    };
    let mut lines: Vec<(String, Style)> = story.into_iter().map(|text| (text, Style::new())).collect();
    if core.signal.is_some() {
        lines[0].1 = Style::new().fg(Color::Red).bold();
    }
    lines.extend(core.missing.iter().map(|text| (text.clone(), Style::new().fg(Color::Yellow))));
    let telling = lines.len();
    // The map shows the one itself, and the other is true of every core file.
    lines.extend(core.start_text().map(|text| (text, Style::new())));
    lines.push((NEVER_HELD.into(), dim()));
    (lines, telling)
}

/// What ended the program, then what the file lacks, as many lines as fit; Help
/// has them all.
pub(super) fn draw_panel(f: &mut Frame, area: Rect, app: &App, core: &CoreView) {
    let title = format!(" {} · core file, written by {} · a single moment in time ", core.file, core.writer);
    let block = table_block(title, area.width);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let rows = inner.height as usize;
    let (mut lines, telling) = panel_lines(app, core, inner.width.saturating_sub(1) as usize, rows);
    let more = telling.saturating_sub(rows);
    lines.truncate(rows);
    let last = lines.len().saturating_sub(1);
    let drawn: Vec<Line> = lines
        .into_iter()
        .enumerate()
        .map(|(i, (text, style))| {
            // The last line says that there is more.
            let hint = if more > 0 && i == last { format!(" (and {more} more: ?)") } else { String::new() };
            let room = (inner.width as usize).saturating_sub(hint.len());
            let text = clip(&format!(" {text}"), room);
            let x = inner.x + text.chars().count() as u16;
            let place = Rect { x, y: inner.y + i as u16, width: hint.len() as u16, height: 1 };
            app.note(place, Spot::Key(KeyCode::Char('?')));
            Line::from(vec![Span::styled(text, style), Span::styled(hint, dim())])
        })
        .collect();
    f.render_widget(Paragraph::new(drawn), inner);
}

/// The columns of the mappings, with addresses of `digits`.
fn mapping_columns(digits: usize) -> Vec<Column> {
    let (digits, by) = (digits as u16, Order::Mappings);
    vec![
        Column::new(0, "start", digits, digits).sorts(by(SortKey::Address)),
        Column::new(4, "end", digits, digits).sorts(by(SortKey::Address)),
        Column::new(0, "size", 7, 7).sorts(by(SortKey::Size)),
        Column::new(0, "perm", 4, 4),
        Column::new(3, "kind", 14, 13),
        Column::new(1, "in core", 7, 7).sorts(by(SortKey::InCore)),
        Column::new(2, "from file", 9, 7),
        Column::new(0, "not known", 9, 7),
        Column::names("name", 20, 24),
    ]
}

/// The mappings, with how much of each is known, and from where, in place of
/// how much of a live program's is in RAM. Of a great many, only the rows on
/// screen are made.
pub(super) fn draw_mappings(f: &mut Frame, area: Rect, app: &mut App) {
    let rows_visible = area.height.saturating_sub(3).max(1) as usize;
    app.grid.rows_visible = rows_visible as u64;
    let Some(core) = &app.core else { return };
    // Short addresses, before any column is left out.
    let (own, all) = address_digits(app.view());
    let digits = if shows_all(&mapping_columns(all), area.width.saturating_sub(2)) { all } else { own };
    let total = app.view().vma_count();
    let selected = app.mappings.selected.min(total.saturating_sub(1));
    let first = app.lists.borrow_mut().first_row(List::Mappings, selected, rows_visible, total);
    let size = |bytes: u64| if bytes == 0 { "-".to_string() } else { format_size_short(bytes) };
    let arenas = app.view().arenas();
    let row = |v: &mlv_core::Vma| {
        let kind = arenas.kind_of(v);
        let color = to_color(kind_rgb(kind), app.truecolor);
        let m = core.mapping(v.start);
        let of = |bytes: fn(&crate::coreview::CoreMap) -> u64| size(m.map_or(0, bytes));
        let unknown = of(|m| if m.no_access() { 0 } else { m.unknown() });
        let cells = vec![
            Line::from(addr_text(v.start, digits)),
            Line::from(addr_text(v.end, digits)),
            Line::from(format_size_short(v.len())),
            Line::from(app.access_text(v)),
            Line::from(Span::styled(kind.label(), Style::new().fg(color))),
            Line::from(of(|m| m.held)),
            Line::from(of(|m| m.from_file)),
            Line::from(Span::styled(unknown, Style::new().fg(Color::Yellow))),
            Line::from(mapping_name(v, area.width < MIN_WIDTH_FOR_INSPECTOR).to_string()),
        ];
        ListRow { cells, style: Style::new() }
    };
    let rows = app.sorted_mappings().into_iter().skip(first).take(rows_visible).map(row).collect();
    let title = format!(
        " mappings · {total} · by {} (s) · Enter: show on map · contents: in the core file, from the mapped file, or \
         not known ",
        app.mappings.sort.label()
    );
    let columns = mapping_columns(digits);
    let (list, selected) = (Some(List::Mappings), Some(selected - first));
    let rest = Rest { from: Some(first), ..Rest::default() };
    draw_listing_with(f, area, app, Listing { title, list, columns, rows, selected }, rest);
}

/// The most registers side by side under a call stack, and the columns that the
/// name and the value of one can take.
const REGISTER_COLUMNS: usize = 2;
const REGISTER_WIDTH: usize = 24;

/// From this width on, the registers stand beside the stack, in one column of
/// this many columns of the screen, with what each points to.
const REGISTERS_BESIDE_FROM: u16 = 150;
const REGISTERS_BESIDE_WIDTH: u16 = 60;

/// Rows the stack keeps before the registers get any: its border, its header
/// and a few functions.
const STACK_ROWS: u16 = 8;

/// The rows the list of threads keeps where the screen is low: two threads,
/// under the header and inside the border.
const THREADS_ROWS: u16 = 5;

/// Where the panels of the Threads tab are.
struct ThreadPanels {
    threads: Rect,
    stack: Option<Rect>,
    /// With the number of registers side by side.
    registers: Option<(Rect, usize)>,
}

impl ThreadPanels {
    /// In `area`, for so many `threads` of so many `registers`. Where there is
    /// no room for both the stack and the registers, the stack has it, or the
    /// registers where `swapped`.
    fn of(area: Rect, threads: usize, registers: usize, swapped: bool) -> ThreadPanels {
        let rows = (threads.min(1000) as u16 + 3).min((area.height / 3).max(THREADS_ROWS));
        let [threads, under] = Layout::vertical([Constraint::Length(rows), Constraint::Min(0)]).areas(area);
        let columns = (area.width as usize / REGISTER_WIDTH).clamp(1, REGISTER_COLUMNS);
        let rows = |columns: usize| registers.div_ceil(columns) as u16 + 2;
        if area.width >= REGISTERS_BESIDE_FROM && under.height >= rows(1) {
            let widths = [Constraint::Min(0), Constraint::Length(REGISTERS_BESIDE_WIDTH)];
            let [stack, beside] = Layout::horizontal(widths).areas(under);
            ThreadPanels { threads, stack: Some(stack), registers: Some((beside, 1)) }
        } else if under.height >= rows(columns) + STACK_ROWS {
            let heights = [Constraint::Min(0), Constraint::Length(rows(columns))];
            let [stack, registers] = Layout::vertical(heights).areas(under);
            ThreadPanels { threads, stack: Some(stack), registers: Some((registers, columns)) }
        } else if swapped {
            ThreadPanels { threads, stack: None, registers: Some((under, columns)) }
        } else {
            ThreadPanels { threads, stack: Some(under), registers: None }
        }
    }
}

/// The threads, each with the code it was in and where the program's own code
/// had called that; the call stack of the one selected; and its registers, with
/// what they point to.
pub(super) fn draw_threads(f: &mut Frame, area: Rect, app: &mut App) {
    let Some(core) = &app.core else { return };
    let total = core.threads.len();
    let selected = app.threads.selected.min(total.saturating_sub(1));
    let panels = ThreadPanels::of(area, total, core.registers.len(), app.threads.registers);
    let in_stack = app.threads.in_stack.is_some();
    let mut page = rows_shown(panels.threads.height, 0).max(1);
    let first = app.lists.borrow_mut().first_row(List::Threads, selected, page, total);
    let row = |(i, t): (usize, &CoreThread)| {
        let crashed = i == 0 && core.signal.is_some();
        let what = match (crashed, t.tid == app.target.pid) {
            (true, true) => "main, got the signal",
            (true, false) => "got the signal",
            (false, true) => "main",
            (false, false) => "",
        };
        let style = if crashed { Style::new().fg(Color::Red).bold() } else { Style::new() };
        let code = match (app.view().vma_at(t.ip), app.stack_rows(t).next()) {
            (None, _) => format!("nothing is {} there", app.mapped()),
            (_, Some(row)) => app.row_text(t, &row),
            (_, None) => app.place_text(t.ip),
        };
        let named = app.view().heap().stack(t.stack).is_some_and(|st| st.is_named());
        let from = match (t.walked.get().filter(|_| named), app.own_row(t)) {
            // The column has its place while the stack is followed and named.
            (None, _) => "…".into(),
            (_, Some(row)) if row.number > 0 => app.row_text(t, &row),
            (Some(stack), None) if stack.cut().is_some() => "?".into(),
            _ => String::new(),
        };
        let cells = vec![
            Line::from(t.tid.to_string()),
            Line::from(Span::styled(what, style)),
            Line::from(format!("{:#x}", t.ip)),
            Line::from(format!("{:#x}", t.sp)),
            Line::from(code),
            Line::from(from),
        ];
        // The row stays marked while the cursor is in its stack.
        let style = if in_stack && i == selected { Style::new().bg(Color::Indexed(235)) } else { Style::new() };
        ListRow { cells, style }
    };
    let rows = core.threads.iter().enumerate().skip(first).take(page).map(row).collect();
    // Both columns of functions have half of what the first two leave. Once
    // that is enough for most functions, the other columns get a place.
    let function = (area.width.saturating_sub(2 + 8 + 20 + 3) / 2).clamp(20, 36);
    let columns = vec![
        Column::new(0, "tid", 8, 7),
        Column::new(0, "", 20, 20).marked(),
        Column::new(2, "instruction", 18, 18),
        Column::new(3, "stack pointer", 18, 18),
        Column::names("in", function, function).marked(),
        Column::rest(1, "called from", function).marked(),
    ];
    let title = format!(" threads · {total} · Enter: show the stack on the map ");
    let (list, row) = (Some(List::Threads), (!in_stack).then_some(selected - first));
    let rest = Rest { from: Some(first), ..Rest::default() };
    draw_listing_with(f, panels.threads, app, Listing { title, list, columns, rows, selected: row }, rest);
    if let Some(t) = core.threads.get(selected) {
        if let Some(area) = panels.stack {
            let rows = draw_stack(f, area, app, t, panels.registers.is_none());
            if in_stack {
                page = rows;
            }
        }
        if let Some((area, columns)) = panels.registers {
            let of = thread_label(app, t.tid);
            let title = match panels.stack {
                None => format!(" registers of thread {of} · r: call stack "),
                Some(_) if columns == 1 && area.width == REGISTERS_BESIDE_WIDTH => {
                    " registers, and what they point to ".into()
                }
                Some(_) => format!(" registers of thread {of}, and what they point to "),
            };
            let mut block = table_block(title, area.width);
            let inner = block.inner(area);
            let has_no_row = |i: &usize| i % core.registers.len().div_ceil(columns) >= inner.height as usize;
            let hidden = (0..core.registers.len()).filter(has_no_row).count();
            if hidden > 0 {
                block = block.title_bottom(Line::styled(format!(" {hidden} not shown "), dim()));
            }
            f.render_widget(block, area);
            f.render_widget(Paragraph::new(register_lines(app, core, t, columns, inner.width as usize)), inner);
        }
    }
    app.grid.rows_visible = page as u64;
}

/// The call stack of thread `t`, function by function, and why it ends where it
/// does not reach the thread's first function. Returns how many functions it
/// has room for. `alone` says that the registers have no place beside it.
fn draw_stack(f: &mut Frame, area: Rect, app: &App, t: &CoreThread, alone: bool) -> usize {
    let (rows, total) = app.stack_rows(t).fold((0usize, 0), |(rows, _), row| (rows + 1, row.number + row.times));
    let keys = match (app.threads.in_stack, alone) {
        (Some(_), _) => " · Enter: show the frame on the map · h: back",
        (None, true) => " · r: registers · l: go into the stack",
        (None, false) => " · l: go into the stack",
    };
    let functions = if total == 1 { "1 function".into() } else { format!("{total} functions") };
    let title = format!(" call stack of thread {} · {functions}{keys} ", thread_label(app, t.tid));
    let width = area.width.saturating_sub(2);
    let Some(stack) = t.walked.get() else {
        let block = table_block(title, area.width);
        f.render_widget(Paragraph::new(Line::styled(" reading the stack…", dim())).block(block), area);
        return 1;
    };
    let notes = match stack.cut() {
        Some(why) => {
            let line = Line::styled(format!(" The stack ends here: {why}"), Style::new().fg(Color::Yellow));
            wrapped(line, width as usize)
        }
        None => Vec::new(),
    };
    let visible = rows_shown(area.height, notes.len()).max(1);
    let at = app.threads.in_stack.map(|row| row.min(rows.saturating_sub(1)));
    let first = app.lists.borrow_mut().first_row(List::Stack, at.unwrap_or(0), visible, rows);
    let own = app.own_row(t).map(|row| row.number);
    let shown: Vec<StackRow<'_>> = app.stack_rows(t).skip(first).take(visible).collect();
    // What is the frame's stands with the function whose frame it is.
    let of_frame = |row: &StackRow<'_>, text: &dyn Fn(&CoreFrame) -> String| {
        if row.own { text(&stack.frames()[row.frame]) } else { String::new() }
    };
    let place = |row: &StackRow<'_>| of_frame(row, &|frame| app.place_text(frame.ip));
    let instruction = |row: &StackRow<'_>| of_frame(row, &|frame| format!("{:#x}", frame.ip));
    // Of the rows that come first too, so that the columns hardly ever move.
    const MEASURED: usize = 1000;
    let longest = |text: &dyn Fn(&StackRow<'_>) -> String| {
        let first = app.stack_rows(t).take(MEASURED).map(|row| text(&row).chars().count());
        first.chain(shown.iter().map(|row| text(row).chars().count())).max().unwrap_or(0) as u16
    };
    let (places, instructions) = (longest(&place), longest(&instruction));
    let digits = (total.to_string().len() as u16).max(2);
    // Most functions take no more with their file and line. What else is told of
    // a frame has the rest.
    let function = width.saturating_sub(digits + 1).min(48);
    let columns = vec![
        Column::new(0, "#", digits, digits),
        Column::names("function", function, function).marked(),
        Column::new(2, "in", places, places),
        Column::new(3, "instruction", instructions, instructions),
        Column::new(1, "frame", 6, 6),
    ];
    let list = shown.iter().map(|row| {
        let is_signal = stack.frames()[row.frame].signal;
        let style = match own {
            _ if is_signal || app.is_library_row(t, row) => dim(),
            Some(own) if own == row.number => Style::new().bold(),
            _ => Style::new(),
        };
        let function = match is_signal {
            true => "signal: the kernel called the function above".into(),
            false => app.row_text(t, row),
        };
        let size = of_frame(row, &|frame| frame.size().map_or("?".into(), format_size_short));
        // The rounds of a recursion come first, where they are never cut.
        let cells = [row.number.to_string(), rounds_text(row) + &function, place(row), instruction(row), size];
        ListRow { cells: cells.map(Line::from).to_vec(), style }
    });
    let selected = at.map(|row| row - first);
    let listing = Listing { title, list: Some(List::Stack), columns, rows: list.collect(), selected };
    let more = rows.saturating_sub(first + shown.len());
    draw_listing_with(f, area, app, listing, Rest { notes, from: Some(first), more });
    visible
}

/// A thread's registers in so many `columns`, read down each, with what each
/// value points to.
fn register_lines(app: &App, core: &CoreView, t: &CoreThread, columns: usize, width: usize) -> Vec<Line<'static>> {
    let rows = core.registers.len().div_ceil(columns);
    let each = width / columns;
    let one = |i: usize| -> Vec<Span<'static>> {
        let (Some(name), Some(&value)) = (core.registers.get(i), t.regs.get(i)) else { return Vec::new() };
        // A file's name alone: two registers share a line.
        let target = app.pointer_target(value).map(|(_, what)| match what.starts_with('/') {
            true => format!(" → {}", what.rsplit('/').next().unwrap_or(&what)),
            false => format!(" → {what}"),
        });
        let target = target.unwrap_or_default();
        let name = format!(" {name:<4}");
        let hex = format!("{value:#x}");
        let room = each.saturating_sub(name.len() + hex.len());
        let target = format!("{:<room$}", clip(&target, room.saturating_sub(1)));
        vec![Span::styled(name, dim()), Span::styled(hex, Style::new().fg(Color::White)), Span::raw(target)]
    };
    (0..rows).map(|r| Line::from((0..columns).flat_map(|c| one(c * rows + r)).collect::<Vec<_>>())).collect()
}

/// What the inspector says of `[start, end)` of mapping `v` where that is a
/// stack: whose it is, how much of it was in use, and whose frames lie there,
/// at most `most` of them and in no more than the `room` rows that the panel has
/// left. Nothing where no thread had its stack.
pub(super) fn frame_lines(
    app: &App,
    core: &CoreView,
    v: &mlv_core::Vma,
    (start, end): (u64, u64),
    most: usize,
    width: usize,
    room: usize,
) -> Vec<Line<'static>> {
    let kv = |key: &str, text: String| {
        Line::from(vec![Span::styled(format!("{key:<8}"), dim()), Span::raw(clip(&text, width.saturating_sub(8)))])
    };
    let whose = |t: &CoreThread| {
        let main = if t.tid == app.target.pid { " (main)" } else { "" };
        kv("thread", format!("{}{main}", thread_label(app, t.tid)))
    };
    // How much of the stack is followed, if any of it is.
    let used = |t: &CoreThread| {
        let stack = t.walked.get()?;
        let last = stack.frames().iter().rev().find(|f| f.end != 0)?;
        let of = last.end.checked_sub(t.sp).filter(|_| v.start <= t.sp && last.end <= v.end)?;
        let at_least = if stack.cut().is_some() { "at least " } else { "" };
        Some(kv("stack", format!("{at_least}{} in use", format_size_short(of))))
    };
    let runs = core.frames_in(start, end);
    let Some((t, frames)) = runs.first() else {
        let here: Vec<&CoreThread> = core.threads.iter().filter(|t| v.start <= t.sp && t.sp < v.end).collect();
        let mut lines = Vec::new();
        if let [t] = here[..] {
            lines.push(whose(t));
            lines.extend(used(t));
        }
        // A stack that ends early can have gone on up to here.
        let short = |t: &&CoreThread| t.sp <= start && t.walked.get().is_some_and(|s| s.cut().is_some());
        if here.iter().any(short) {
            lines.push(kv("frame", "not known: the stack is cut off".into()));
        } else if !here.is_empty() && here.iter().all(|t| t.walked.get().is_some()) {
            lines.push(kv("frame", "none: this part is not in use".into()));
        }
        return lines;
    };
    let mut lines = vec![whose(t)];
    lines.extend(used(t));
    let total: usize = runs.iter().map(|(_, frames)| frames.len()).sum();
    let functions = runs.iter().flat_map(|(t, frames)| app.frame_names(t, frames.clone()));
    let mut named: Vec<String> = functions.take(most).map(|(number, name)| format!("#{number} {name}")).collect();
    let frame = t.walked.get().map(|stack| stack.frames()[frames.start]);
    if let (1, Some(f)) = (total, frame) {
        lines.push(kv("frame", named.remove(0)));
        lines.extend(f.size().map(|size| kv("", format!("{}, up to {:#x}", format_size_short(size), f.end))));
        if f.returns_at != 0 && f.returns_at < end && start < f.returns_at + 8 {
            lines.push(kv("", "its return address is here".into()));
        }
        return lines;
    }
    let threads = runs.iter().map(|(t, _)| t.tid).collect::<std::collections::BTreeSet<_>>().len();
    let of = if threads > 1 { format!(" of {threads} threads") } else { String::new() };
    lines.push(kv("frames", format!("{total}{of}")));
    // A row is kept for how many more there are.
    let room = room.saturating_sub(lines.len());
    if total > named.len() || total > room {
        named.truncate(room.saturating_sub(1));
    }
    let more = total - named.len();
    lines.extend(named.into_iter().map(|text| kv("", text)));
    if more > 0 {
        lines.push(kv("", format!("… and {more} more")));
    }
    lines
}

/// Whose frames lie in `[start, end)` of a stack, in a few words, for the lines
/// under a narrow map: "frame", "#6 load config.c:24"; or of several "frames",
/// "#2 to #6", and the functions of the first and the last one, which a line may
/// lack the room for.
pub(super) fn frames_in_short(app: &App, start: u64, end: u64) -> Option<(&'static str, String, Option<String>)> {
    let runs = app.core.as_ref()?.frames_in(start, end);
    let (t, frames) = runs.first()?;
    let named = |i: usize| app.frame_names(t, i..i + 1).next();
    let (first, name) = named(frames.start)?;
    if let [_, _, ..] = runs[..] {
        return Some(("frames", runs.iter().map(|(_, frames)| frames.len()).sum::<usize>().to_string(), None));
    }
    if frames.len() == 1 {
        return Some(("frame", format!("#{first} {name}"), None));
    }
    let (last, last_name) = named(frames.end - 1)?;
    Some(("frames", format!("#{first} to #{last}"), Some(format!("{name} to {last_name}"))))
}

/// Help's first section: what the file says happened, what it lacks, what
/// memlive said while it read it, and what differs from a live program's
/// session. `width` columns are there for it.
pub(super) fn help_lines(app: &App, core: &CoreView, width: u16) -> Vec<Line<'static>> {
    const NAME: usize = 17;
    let mut lines = vec![Line::styled("This core file", Style::new().fg(Color::White).bold())];
    let mut field = |name: &str, texts: Vec<String>| {
        for (i, text) in texts.into_iter().enumerate() {
            let name = format!("{:<NAME$}", if i == 0 { format!("  {name}") } else { String::new() });
            let line = Line::from(vec![Span::styled(name, Style::new().fg(Color::Cyan)), Span::raw(text)]);
            lines.extend(wrapped(line, width as usize));
        }
    };
    field("file", vec![format!("{}, written by {}", core.file, core.writer)]);
    // The callers in three lines, more than most panels have room for.
    let mut story = app.core_story(core, 3 * (width as usize).saturating_sub(NAME));
    story.extend(core.start_text());
    field("what happened", story);
    field("messages", app.session_ledger().notes().iter().map(|n| n.text.to_string()).collect());
    field("code read from", core.elsewhere.clone());
    let texts = |texts: &[&str]| texts.iter().map(|t| t.to_string()).collect();
    field("not known", texts(&[NEVER_HELD]));
    if core.omits {
        field(
            "unlisted",
            texts(&["Memory that the core file does not list. gdb leaves out the kernel's own mappings ([vvar]) and \
                 memory that the program excluded from core files, and it does not say so."]),
        );
    }
    field(
        "perm",
        texts(&[
            "The permissions have only three letters, because a core file does not say whether a mapping is shared \
             or private. A ? stands for a permission that it does not mention. \"from the file's headers\" means \
             that memlive read the permissions from the program or library itself.",
        ]),
    );
    field(
        "?? on the map",
        texts(&["The contents are not in the core file, and memlive found no file on this machine that is certainly \
                 the one the program used."]),
    );
    field(
        "keys",
        texts(&[
            "E goes back to the crash. In the Threads tab, l goes into the call stack of the selected thread, Enter \
             shows the frame of a function on the map, and h goes back. If there is no room for both, r switches \
             between the stack and the registers. Keys for time, recordings and heap walks do nothing here.",
        ]),
    );
    lines.push(Line::raw(""));
    lines
}

/// What the columns of the arenas' table mean. Those of memory in RAM stay
/// unknown.
pub(super) fn arena_notes() -> Vec<Line<'static>> {
    [
        " usable: memory that the program can use · live: blocks in use · overhead: what malloc needs besides them · \
         free: the rest",
        " largest free: the longest stretch without a live block · frag: how much of the free memory is outside that \
         stretch (0% = all free memory is in one piece)",
        " A core file does not say how much is in RAM, so bloat and trim are not known either",
        " * memlive could not read all of this arena, so live is too low and free is too high",
    ]
    .map(|note| Line::styled(note, dim()))
    .to_vec()
}

/// "1 part", "3 parts" of a heap, in a message.
pub(crate) fn parts(n: u32) -> String {
    if n == 1 { "1 part of it".into() } else { format!("{n} parts of it") }
}

/// A tab with nothing to list from a core file, and why.
pub(super) fn draw_nothing(f: &mut Frame, area: Rect, title: &str, why: &[&str]) {
    let lines = why.iter().map(|l| Line::styled(format!(" {l}"), dim())).collect();
    let block = table_block(format!(" {title} "), area.width);
    f.render_widget(Paragraph::new(indented(lines, area.width.saturating_sub(2))).block(block), area);
}
