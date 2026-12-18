//! What a core file's session draws of its own: the panel that says what ended
//! the program, in the timeline's place, and the tables of its mappings and
//! threads, whose columns are what a core file tells.

use mlv_core::units::format_size_short;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use crate::app::App;
use crate::coreview::{CoreThread, CoreView};
use crate::palette::{kind_rgb, to_color};
use crate::ui::fit::wrapped;
use crate::ui::table::{Column, ListRow, Listing, draw_listing, shows_all};
use crate::ui::{
    MIN_WIDTH_FOR_INSPECTOR, addr_text, address_digits, clip, dim, mapping_name, table_block, thread_label,
};

/// What no core file holds, whoever wrote it.
pub(super) const NEVER_HELD: &str =
    "in no core file: which pages were in RAM, the threads' names, who allocated a block and when";

/// In place of what only a walk of the heap tells.
pub(super) const NOT_WALKED: &str =
    "The heap in the core file is being walked, or could not be: the Help tab says why.";

/// What ended the program, then what the file lacks, as many lines as fit; Help
/// has them all.
pub(super) fn draw_panel(f: &mut Frame, area: Rect, app: &App, core: &CoreView) {
    let title =
        format!(" {} · a core file, written by {} · one moment, which does not change ", core.file, core.writer);
    let block = table_block(title, area.width);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let mut lines: Vec<(String, Style)> = Vec::new();
    for text in app.core_story(core) {
        let first = lines.is_empty() && core.signal.is_some();
        lines.push((text, if first { Style::new().fg(Color::Red).bold() } else { Style::new() }));
    }
    lines.extend(core.missing.iter().map(|text| (text.clone(), Style::new().fg(Color::Yellow))));
    let rows = inner.height as usize;
    let more = lines.len().saturating_sub(rows);
    // True of every core file, so nothing to count when there is no room.
    lines.push((NEVER_HELD.into(), dim()));
    lines.truncate(rows);
    let last = lines.len().saturating_sub(1);
    let drawn: Vec<Line> = lines
        .into_iter()
        .enumerate()
        .map(|(i, (text, style))| {
            // The last line says that there is more.
            let hint = if more > 0 && i == last { format!(" (and {more} more: ?)") } else { String::new() };
            let room = (inner.width as usize).saturating_sub(hint.len());
            Line::from(vec![Span::styled(clip(&format!(" {text}"), room), style), Span::styled(hint, dim())])
        })
        .collect();
    f.render_widget(Paragraph::new(drawn), inner);
}

/// The columns of the mappings, with addresses of `digits`.
fn mapping_columns(digits: usize) -> Vec<Column> {
    let digits = digits as u16;
    vec![
        Column::new(0, "start", digits, digits),
        Column::new(4, "end", digits, digits),
        Column::new(0, "size", 7, 7),
        Column::new(0, "perm", 4, 4),
        Column::new(3, "kind", 14, 13),
        Column::new(1, "in core", 7, 7),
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
    let first = selected.saturating_sub(rows_visible - 1);
    let size = |bytes: u64| if bytes == 0 { "-".to_string() } else { format_size_short(bytes) };
    let row = |v: &mlv_core::Vma| {
        let color = to_color(kind_rgb(v.kind), app.truecolor);
        let m = core.mapping(v.start);
        let of = |bytes: fn(&crate::coreview::CoreMap) -> u64| size(m.map_or(0, bytes));
        let unknown = of(|m| if m.no_access() { 0 } else { m.unknown() });
        let cells = vec![
            Line::from(addr_text(v.start, digits)),
            Line::from(addr_text(v.end, digits)),
            Line::from(format_size_short(v.len())),
            Line::from(app.access_text(v)),
            Line::from(Span::styled(v.kind.label(), Style::new().fg(color))),
            Line::from(of(|m| m.held)),
            Line::from(of(|m| m.from_file)),
            Line::from(Span::styled(unknown, Style::new().fg(Color::Yellow))),
            Line::from(mapping_name(v, area.width < MIN_WIDTH_FOR_INSPECTOR).to_string()),
        ];
        ListRow { cells, style: Style::new() }
    };
    let rows = app.sorted_mappings().into_iter().skip(first).take(rows_visible).map(row).collect();
    let title = format!(
        " mappings · {total} · by {} (s) · Enter shows it on the map · contents: in the core file, from the file mapped, \
         not known ",
        app.mappings.sort.label()
    );
    let columns = mapping_columns(digits);
    draw_listing(f, area, Listing { title, columns, rows, selected: Some(selected - first) });
}

/// The most registers side by side under the threads, and the columns that the
/// name and the value of one can take.
const REGISTER_COLUMNS: usize = 2;
const REGISTER_WIDTH: usize = 24;

/// The rows the list of threads keeps where the screen is too low for it and
/// for every register: two threads, under the header and inside the border.
const THREADS_ROWS: u16 = 5;

/// The threads, each with the code it was in, and the registers of the one
/// selected with what they point to.
pub(super) fn draw_threads(f: &mut Frame, area: Rect, app: &mut App) {
    let Some(core) = &app.core else { return };
    let beside = (area.width as usize / REGISTER_WIDTH).clamp(1, REGISTER_COLUMNS);
    let rows_of_registers = core.registers.len().div_ceil(beside);
    let registers_height = (rows_of_registers as u16 + 2).min(area.height.saturating_sub(THREADS_ROWS));
    let [list, registers] = Layout::vertical([Constraint::Min(0), Constraint::Length(registers_height)]).areas(area);
    let rows_visible = list.height.saturating_sub(3).max(1) as usize;
    let total = core.threads.len();
    let selected = app.threads.selected.min(total.saturating_sub(1));
    let first = selected.saturating_sub(rows_visible - 1);
    let row = |(i, t): (usize, &CoreThread)| {
        let crashed = i == 0 && core.signal.is_some();
        let what = match (crashed, t.tid == app.target.pid) {
            (true, true) => "main, got the signal",
            (true, false) => "got the signal",
            (false, true) => "main",
            (false, false) => "",
        };
        let style = if crashed { Style::new().fg(Color::Red).bold() } else { Style::new() };
        let code = match app.view().vma_at(t.ip) {
            Some(_) => app.code_text(t),
            None => format!("nothing is {} there", app.mapped()),
        };
        let cells = vec![
            Line::from(t.tid.to_string()),
            Line::from(Span::styled(what, style)),
            Line::from(format!("{:#x}", t.ip)),
            Line::from(format!("{:#x}", t.sp)),
            Line::from(code),
        ];
        ListRow { cells, style: Style::new() }
    };
    let rows = core.threads.iter().enumerate().skip(first).take(rows_visible).map(row).collect();
    let columns = vec![
        Column::new(0, "tid", 8, 7),
        Column::new(0, "", 20, 20),
        Column::new(1, "instruction", 18, 18),
        Column::new(2, "stack pointer", 18, 18),
        Column::names("in", 20, 36),
    ];
    let title = format!(" threads · {total} · Enter shows the stack on the map ");
    draw_listing(f, list, Listing { title, columns, rows, selected: Some(selected - first) });
    if let Some(t) = core.threads.get(selected) {
        let title = format!(" registers of thread {}, and what they point to ", thread_label(app, t.tid));
        let mut block = table_block(title, area.width);
        let inner = block.inner(registers);
        let has_no_row = |i: &usize| i % rows_of_registers >= inner.height as usize;
        let hidden = (0..core.registers.len()).filter(has_no_row).count();
        if hidden > 0 {
            block = block.title_bottom(Line::styled(format!(" not shown: {hidden} of them "), dim()));
        }
        f.render_widget(block, registers);
        f.render_widget(Paragraph::new(register_lines(app, core, t, beside, inner.width as usize)), inner);
    }
    app.grid.rows_visible = rows_visible as u64;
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
    field("what happened", app.core_story(core));
    field("messages", app.session_ledger().notes().iter().map(|n| n.text.to_string()).collect());
    let texts = |texts: &[&str]| texts.iter().map(|t| t.to_string()).collect();
    field("not known", texts(&[NEVER_HELD]));
    if core.omits {
        field(
            "unlisted",
            texts(&[
                "where the file lists no mapping: gdb leaves out the kernel's own ([vvar]) and memory the program \
                     marked not to be dumped, without a word",
            ]),
        );
    }
    field(
        "perm",
        texts(&[
            "three letters, as no core file tells shared from private, and ? for one it does not tell; \"from its \
             file's headers\" where the program's or library's own file says how it is loaded",
        ]),
    );
    field(
        "?? on the map",
        texts(&["contents neither in the core file nor in a file here that is provably the one the program had"]),
    );
    field(
        "keys",
        texts(&[
            "E goes back to the crash; those of time, recordings and heap walks have nothing to do here, and say so",
        ]),
    );
    lines.push(Line::raw(""));
    lines
}

/// What the columns of the arenas' table mean. Those of memory in RAM stay
/// unknown.
pub(super) fn arena_notes() -> Vec<Line<'static>> {
    [
        " usable: mapped with access · live: bytes in blocks in use · free: usable minus live",
        " largest free: the longest stretch without a live block · frag: share of free memory",
        "   outside it (0% = all free memory in one piece)",
        " in RAM, bloat (in RAM minus live) and trim (what malloc_trim would give back) are not in a core file",
        " * not all of the arena could be walked: live is too low and free too high there",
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
    let lines: Vec<Line> = why.iter().map(|l| Line::styled(format!(" {l}"), dim())).collect();
    let block = table_block(format!(" {title} "), area.width);
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(block), area);
}
