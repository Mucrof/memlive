//! What the Events tab shows in place of the log: the findings of a
//! pointer scan, and the biography of an address range.

use mlv_core::units::{addr_width, counted, format_size_short};
use mlv_core::walk::ChunkState;
use mlv_core::{Body, Event};
use ratatui::Frame;
use ratatui::layout::{Margin, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use crate::app::{App, BiographyState, FindingsKind, FindingsState, Found};
use crate::heapview::{short_name, site_name};
use crate::lists::List;
use crate::ui::events::{Places, event_line, filter_label, rel_secs};
use crate::ui::inspector::free_chunk_place;
use crate::ui::{
    MIN_WIDTH_FOR_INSPECTOR, addr_text, address_digits, dim, draw_lines, message, note_rows, thread_label,
};

/// The result of a pointer scan: who points into a range, or the blocks a leak
/// scan found unreachable.
pub(super) fn draw_findings(f: &mut Frame, area: Rect, app: &App) {
    let Some(view) = &app.findings else { return };
    let height = area.height.saturating_sub(2) as usize;
    let heap = app.live().heap();
    let (own, all) = address_digits(app.live());
    let aw = if area.width < MIN_WIDTH_FOR_INSPECTOR { own } else { all };
    let keys = "j k: select · Enter: go there · Esc: back";
    let not_known = app.core.as_ref().map_or(0, |core| core.pointers_not_known());
    let what = match view.what {
        FindingsKind::WhoPoints { start, end } => format!("pointers into {start:#x}-{end:#x}"),
        FindingsKind::Leaks => "leak scan".to_string(),
    };
    let (title, lines): (String, Vec<Line>) = match &view.state {
        FindingsState::Working(_) if app.core.is_some() => (
            format!(" {what} · reading the core file "),
            message(area, "memlive is searching the memory in the core file. You can keep working in the meantime."),
        ),
        FindingsState::Working(_) => (
            format!(" {what} · searching the program's memory "),
            message(
                area,
                "The program is stopped while memlive searches its memory. This usually takes a few milliseconds.",
            ),
        ),
        FindingsState::Failed(why) => (format!(" {what} "), message(area, &format!("failed: {why}"))),
        FindingsState::Done(Found::Pointers(hits)) => {
            let lines = hits
                .iter()
                .map(|h| match h.holder {
                    mlv_core::pointers::Holder::Memory(at) => {
                        let place = match heap.at(at) {
                            Some((b, _)) if app.core.is_some() => format!("in block {b:#x} (+{:#x})", at - b),
                            Some((b, al)) => {
                                format!("in block {b:#x} (+{:#x}), {}", at - b, short_name(&site_name(heap, al.stack)))
                            }
                            None => {
                                app.live().vma_at(at).map(|v| format!("in {}", v.display_name())).unwrap_or_default()
                            }
                        };
                        Line::from(vec![
                            Span::styled(format!("{} ", addr_text(at, aw)), Style::new().fg(Color::White)),
                            Span::raw(format!("holds {:#x}  ", h.value)),
                            Span::styled(place, dim()),
                        ])
                    }
                    mlv_core::pointers::Holder::Register { tid, .. } => Line::from(vec![
                        Span::styled(
                            format!(
                                "{:>aw$} ",
                                format!("register {}", h.holder.register(&app.target.arch).unwrap_or("?"))
                            ),
                            Style::new().fg(Color::White),
                        ),
                        Span::raw(format!("holds {:#x}  ", h.value)),
                        Span::styled(format!("of thread {}", thread_label(app, tid)), dim()),
                    ]),
                })
                .collect();
            let unread = match not_known {
                0 => String::new(),
                n => format!(", but {} of memory is not known", format_size_short(n)),
            };
            (format!(" {what} · {} found{unread} · {keys} ", hits.len()), lines)
        }
        FindingsState::Done(Found::Leaks(r)) => {
            let bytes: u64 = r.unreachable.iter().map(|(s, e)| e - s).sum();
            let now = app.live().last_ts_ns();
            let lines = r
                .unreachable
                .iter()
                .map(|&(s, e)| {
                    let (site, age) = match heap.at(s).filter(|_| app.core.is_none()) {
                        Some((_, al)) => (
                            short_name(&site_name(heap, al.stack)).to_string(),
                            format!("{:.1}s old", now.saturating_sub(al.born_ns) as f64 / 1e9),
                        ),
                        None => (String::new(), String::new()),
                    };
                    Line::from(vec![
                        Span::styled(format!("{s:0aw$x} "), Style::new().fg(Color::White)),
                        Span::raw(format!("{:>7}  {site}  ", format_size_short(e - s))),
                        Span::styled(age, dim()),
                    ])
                })
                .collect();
            (
                format!(
                    " {what} · nothing points to {} of {} ({}){} · searched {} of data and {} of blocks{} · \
                     {keys} ",
                    r.unreachable.len(),
                    counted(r.blocks as u64, "block"),
                    format_size_short(bytes),
                    match not_known {
                        0 => String::new(),
                        n => format!(", but {} of memory is not known", format_size_short(n)),
                    },
                    format_size_short(r.root_bytes),
                    format_size_short(r.block_bytes),
                    match app.core {
                        Some(_) => String::new(),
                        None => format!(", program stopped for {:.1} ms", r.stopped_ns as f64 / 1e6),
                    }
                ),
                lines,
            )
        }
    };
    let first = app.lists.borrow_mut().first_row(List::Findings, view.selected, height, view.len());
    note_rows(app, area.inner(Margin::new(1, 1)), List::Findings, first..view.len());
    let lines: Vec<Line> = lines
        .into_iter()
        .enumerate()
        .skip(first)
        .take(height)
        .map(|(i, l)| if i == view.selected && !view.is_empty() { l.style(Style::new().reversed()) } else { l })
        .collect();
    draw_lines(f, area, title, lines);
}

/// The biography of an address range, read from the recording: every event that
/// changed it, the selected one highlighted.
pub(super) fn draw_biography(f: &mut Frame, area: Rect, app: &App) {
    let Some(view) = &app.biography else { return };
    let height = area.height.saturating_sub(2) as usize;
    let places =
        Places { digits: addr_width(view.end.saturating_sub(1)), narrow: area.width < MIN_WIDTH_FOR_INSPECTOR };
    let range = format!("{:#x}-{:#x}", view.start, view.end);
    let (title, lines): (String, Vec<Line>) = match &view.state {
        BiographyState::Reading { progress, .. } => (
            format!(" history of {range} · reading the recording, {:.0}% ", progress * 100.0),
            message(area, "memlive is reading the whole recording. You can keep working in the meantime."),
        ),
        BiographyState::Failed(why) => {
            (format!(" history of {range} "), message(area, &format!("memlive could not read it: {why}")))
        }
        BiographyState::Done(b) if b.events.is_empty() => (
            format!(" history of {range} · empty "),
            message(area, "No recorded event changed this memory. Press Esc or B to go back."),
        ),
        BiographyState::Done(b) => {
            let kept = if b.total > b.events.len() as u64 {
                format!(", only the last {} shown", b.events.len())
            } else {
                String::new()
            };
            let shown = app.biography_shown();
            let filtered = if app.events.filter.is_empty() {
                String::new()
            } else {
                format!(" · {} match the filter {} (f)", shown.len(), filter_label(app))
            };
            let title = format!(
                " history of {range} · {} events{kept}{filtered} · until +{:.1}s · j k: select · Enter: go to that \
                 moment · Esc: back ",
                b.total,
                app.timeline.rel(b.scanned_to_ns)
            );
            let selected = view.selected.min(shown.len().saturating_sub(1));
            let first = app.lists.borrow_mut().first_row(List::Biography, selected, height, shown.len());
            note_rows(app, area.inner(Margin::new(1, 1)), List::Biography, first..shown.len());
            let mut lines: Vec<Line> = shown[first..(first + height).min(shown.len())]
                .iter()
                .enumerate()
                .map(|(i, &k)| {
                    let line = biography_line(app, &b.events[k].1, view.start, view.end, places);
                    if first + i == selected { line.style(Style::new().reversed()) } else { line }
                })
                .collect();
            if shown.is_empty() {
                lines = message(area, "No event matches the filter. Press f to change it.");
            }
            (title, lines)
        }
    };
    draw_lines(f, area, title, lines);
}

/// One event of a biography: what `event_line` says, and for allocator
/// events and walks, which it does not show, what they did here.
fn biography_line(app: &App, e: &Event, start: u64, end: u64, places: Places) -> Line<'static> {
    let aw = places.digits;
    // Names arrive after their stacks, so the present knows the most; a
    // replay has no present, and the moment it shows knows them.
    let site = |stack| {
        let heap = if app.live().heap().stack(stack).is_some() { app.live().heap() } else { app.view().heap() };
        short_name(&site_name(heap, stack)).to_string()
    };
    let who = format!("t{}", e.tid);
    let (tag, color, text) = match &e.body {
        Body::Alloc { addr, size, stack } => {
            ("alloc ", Color::Green, format!("{addr:0aw$x} {:>7} {who:<8} {}", format_size_short(*size), site(*stack)))
        }
        Body::Free { addr, size, .. } => {
            ("free  ", Color::Red, format!("{addr:0aw$x} {:>7} {who}", size.map(format_size_short).unwrap_or_default()))
        }
        Body::PoolAlloc { pool, addr, size, stack } => (
            "pool+ ",
            Color::Green,
            format!("{addr:0aw$x} {:>7} {who:<8} {} (pool {pool})", format_size_short(*size), site(*stack)),
        ),
        Body::PoolFree { pool, addr } => ("pool- ", Color::Red, format!("{addr:0aw$x} {:>7} {who} (pool {pool})", "")),
        Body::Realloc { old, new, size, stack, .. } => (
            "realoc",
            Color::Yellow,
            format!("{old:0aw$x} -> {new:0aw$x} {:>7} {who:<8} {}", format_size_short(*size), site(*stack)),
        ),
        Body::HeapWalk(w) => {
            let here: Vec<_> = w.chunks.iter().filter(|c| c.addr < end && c.addr + c.size > start).collect();
            let text = match here.first() {
                Some(c) => format!(
                    "{:0aw$x} {:>7} {}{}",
                    c.block(),
                    format_size_short(c.size),
                    match c.state {
                        ChunkState::Tcache { .. } | ChunkState::Binned | ChunkState::Top => {
                            format!("free, {}", free_chunk_place(app, c.state))
                        }
                        other => other.describe(),
                    },
                    if here.len() > 1 { format!(" (and {} more chunks)", here.len() - 1) } else { String::new() }
                ),
                None => String::new(),
            };
            ("walk  ", Color::Cyan, text)
        }
        _ => return event_line(app, e, places),
    };
    Line::from(vec![
        Span::styled(format!("{:>9.3}s ", rel_secs(app, e.ts_ns)), dim()),
        Span::styled(tag, Style::new().fg(color)),
        Span::raw(format!(" {text}")),
    ])
}

#[cfg(test)]
mod tests {
    use mlv_core::pointers::{Holder, PointerHit};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::app::{FindingsView, TargetSummary};

    /// A register holding a pointer is named after the machine that ran
    /// the program, which `serve` or the recording reports, not after the
    /// machine of the viewer: index 29 is x29, aarch64's frame pointer, on
    /// a viewer built for x86-64 too, and index 6 is x86-64's rbp on any.
    #[test]
    fn a_register_is_named_after_the_machine_of_the_program() {
        for (arch, reg, name) in [("aarch64", 29, "register x29"), ("x86_64", 6, "register rbp")] {
            let mut app = App::new(TargetSummary { arch: arch.into(), ..TargetSummary::default() });
            app.findings = Some(FindingsView {
                what: FindingsKind::WhoPoints { start: 0x1000, end: 0x1040 },
                state: FindingsState::Done(Found::Pointers(vec![PointerHit {
                    holder: Holder::Register { tid: 7, reg },
                    value: 0x1008,
                }])),
                selected: 0,
            });
            let mut term = Terminal::new(TestBackend::new(80, 5)).unwrap();
            term.draw(|f| draw_findings(f, f.area(), &app)).unwrap();
            let text: String = term.backend().buffer().content().iter().map(|c| c.symbol()).collect();
            assert!(text.contains(&format!("{name} holds 0x1008")), "{arch}: {text}");
        }
    }
}
