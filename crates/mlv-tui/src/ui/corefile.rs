//! What a core file's session draws of its own: the panel that says what ended
//! the program, in the timeline's place, and the tables of its mappings and
//! threads, whose columns are what a core file tells.

use mlv_core::units::{addr_width, format_size_short};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, TableState, Wrap};

use crate::app::App;
use crate::coreview::{CoreThread, CoreView};
use crate::palette::{kind_rgb, to_color};
use crate::ui::{clip, dim, table_block, thread_label};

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
    let block = table_block(title);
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

/// The mappings, with how much of each is known, and from where, in place of
/// how much of a live program's is in RAM.
pub(super) fn draw_mappings(f: &mut Frame, area: Rect, app: &mut App) {
    let rows_visible = area.height.saturating_sub(3).max(1) as usize;
    app.grid.rows_visible = rows_visible as u64;
    let Some(core) = &app.core else { return };
    let aw = addr_width(app.view().vmas().next_back().map(|v| v.end - 1).unwrap_or(0));
    let total = app.view().vma_count();
    let selected = app.mappings.selected.min(total.saturating_sub(1));
    let first = selected.saturating_sub(rows_visible - 1);
    let size = |bytes: u64| if bytes == 0 { "-".to_string() } else { format_size_short(bytes) };
    let rows = app.sorted_mappings().into_iter().skip(first).take(rows_visible).map(|v| {
        let color = to_color(kind_rgb(v.kind), app.truecolor);
        let m = core.mapping(v.start);
        let of = |bytes: fn(&crate::coreview::CoreMap) -> u64| size(m.map_or(0, bytes));
        Row::new(vec![
            Cell::from(format!("{:0aw$x}", v.start)),
            Cell::from(format!("{:0aw$x}", v.end)),
            Cell::from(format_size_short(v.len())),
            Cell::from(app.access_text(v)),
            Cell::from(Span::styled(v.kind.label(), Style::new().fg(color))),
            Cell::from(of(|m| m.held)),
            Cell::from(of(|m| m.from_file)),
            Cell::from(Span::styled(
                of(|m| if m.no_access() { 0 } else { m.unknown() }),
                Style::new().fg(Color::Yellow),
            )),
            Cell::from(v.display_name().to_string()),
        ])
    });
    let widths = [
        Constraint::Length(aw as u16),
        Constraint::Length(aw as u16),
        Constraint::Length(7),
        Constraint::Length(4),
        Constraint::Length(14),
        Constraint::Length(7),
        Constraint::Length(9),
        Constraint::Length(9),
        Constraint::Min(10),
    ];
    let table = Table::new(rows, widths)
        .header(
            Row::new(["start", "end", "size", "perm", "kind", "in core", "from file", "not known", "name"])
                .style(dim().bold()),
        )
        .block(table_block(format!(
            " mappings · {total} · contents: in the core file, from the file mapped, not known · by {} (s) · Enter shows \
             it on the map ",
            app.mappings.sort.label()
        )))
        .row_highlight_style(Style::new().bg(Color::Indexed(237)).bold());
    let mut state = TableState::default().with_selected(Some(selected - first));
    f.render_stateful_widget(table, area, &mut state);
}

/// Registers side by side under the threads.
const REGISTER_COLUMNS: usize = 2;

/// The threads, each with the code it was in, and the registers of the one
/// selected with what they point to.
pub(super) fn draw_threads(f: &mut Frame, area: Rect, app: &mut App) {
    let Some(core) = &app.core else { return };
    let rows_of_registers = core.registers.len().div_ceil(REGISTER_COLUMNS) as u16 + 2;
    let [list, registers] =
        Layout::vertical([Constraint::Min(4), Constraint::Length(rows_of_registers.min(area.height / 2))]).areas(area);
    let rows_visible = list.height.saturating_sub(3).max(1) as usize;
    let total = core.threads.len();
    let selected = app.threads.selected.min(total.saturating_sub(1));
    let first = selected.saturating_sub(rows_visible - 1);
    let rows = core.threads.iter().enumerate().skip(first).take(rows_visible).map(|(i, t)| {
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
        Row::new(vec![
            Cell::from(t.tid.to_string()),
            Cell::from(Span::styled(what, style)),
            Cell::from(format!("{:#x}", t.ip)),
            Cell::from(format!("{:#x}", t.sp)),
            Cell::from(code),
        ])
    });
    let widths = [
        Constraint::Length(8),
        Constraint::Length(20),
        Constraint::Length(18),
        Constraint::Length(18),
        Constraint::Min(20),
    ];
    let table = Table::new(rows, widths)
        .header(Row::new(["tid", "", "instruction", "stack pointer", "in"]).style(dim().bold()))
        .block(table_block(format!(" threads · {total} · Enter shows the stack on the map ")))
        .row_highlight_style(Style::new().bg(Color::Indexed(237)).bold());
    let mut state = TableState::default().with_selected(Some(selected - first));
    f.render_stateful_widget(table, list, &mut state);
    if let Some(t) = core.threads.get(selected) {
        let block = table_block(format!(" registers of thread {}, and what they point to ", thread_label(app, t.tid)));
        let inner = block.inner(registers);
        f.render_widget(block, registers);
        f.render_widget(Paragraph::new(register_lines(app, core, t, inner.width as usize)), inner);
    }
    app.grid.rows_visible = rows_visible as u64;
}

/// A thread's registers in [`REGISTER_COLUMNS`] columns, read down each, with
/// what each value points to.
fn register_lines(app: &App, core: &CoreView, t: &CoreThread, width: usize) -> Vec<Line<'static>> {
    let rows = core.registers.len().div_ceil(REGISTER_COLUMNS);
    let each = width / REGISTER_COLUMNS;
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
    (0..rows).map(|r| Line::from((0..REGISTER_COLUMNS).flat_map(|c| one(c * rows + r)).collect::<Vec<_>>())).collect()
}

/// Help's first section: what the file says happened, what it lacks, what
/// memlive said while it read it, and what differs from a live program's
/// session. `width` columns are there for it.
pub(super) fn help_lines(app: &App, core: &CoreView, width: u16) -> Vec<Line<'static>> {
    const NAME: usize = 17;
    let mut lines = vec![Line::styled("This core file", Style::new().fg(Color::White).bold())];
    let mut field = |name: &str, texts: Vec<String>| {
        let wrapped = texts.iter().flat_map(|text| wrap(text, (width as usize).saturating_sub(NAME)));
        for (i, line) in wrapped.enumerate() {
            let name = format!("{:<NAME$}", if i == 0 { format!("  {name}") } else { String::new() });
            lines.push(Line::from(vec![Span::styled(name, Style::new().fg(Color::Cyan)), Span::raw(line)]));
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

/// `text` in lines of at most `width` columns, cut between words; a longer
/// word has a line of its own.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    for word in text.split(' ') {
        let line = lines.last_mut().expect("never empty");
        if line.is_empty() {
            line.push_str(word);
        } else if Span::raw(&*line).width() + 1 + Span::raw(word).width() <= width {
            line.push(' ');
            line.push_str(word);
        } else {
            lines.push(word.to_string());
        }
    }
    lines
}

/// What the columns of the arenas' table mean, under what a walk of the heap
/// found. Those of memory in RAM stay unknown.
pub(super) fn arena_notes(walk: String) -> Vec<Line<'static>> {
    let mut notes = vec![Line::styled(walk, Style::new().fg(Color::White))];
    notes.extend(
        [
            " usable: mapped with access · live: bytes in blocks in use · free: usable minus live",
            " largest free: the longest stretch without a live block · frag: share of free memory",
            "   outside it (0% = all free memory in one piece)",
            " in RAM, bloat (in RAM minus live) and trim (what malloc_trim would give back) are not in a core file",
            " * not all of the arena could be walked: live is too low and free too high there",
        ]
        .map(|note| Line::styled(note, dim())),
    );
    notes
}

/// "1 part", "3 parts" of a heap, in a message.
pub(crate) fn parts(n: u32) -> String {
    if n == 1 { "1 part of it".into() } else { format!("{n} parts of it") }
}

/// A tab with nothing to list from a core file, and why.
pub(super) fn draw_nothing(f: &mut Frame, area: Rect, title: &str, why: &[&str]) {
    let lines: Vec<Line> = why.iter().map(|l| Line::styled(format!(" {l}"), dim())).collect();
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(table_block(format!(" {title} "))), area);
}
