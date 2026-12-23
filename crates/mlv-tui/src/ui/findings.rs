//! What the Events tab shows in place of the log: the findings of a
//! pointer scan, and the biography of an address range.

use mlv_core::pointers::SCAN_BUDGET;
use mlv_core::units::{addr_width, counted, format_size, format_size_short};
use mlv_core::walk::ChunkState;
use mlv_core::{Body, Event};
use ratatui::Frame;
use ratatui::layout::{Margin, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use crate::app::{App, BiographyState, FindingsKind, FindingsState, Found, NOT_IN_THE_CORE_FILE, not_searched};
use crate::heapview::{short_name, site_name};
use crate::lists::List;
use crate::ui::events::{Places, event_line, filter_label, rel_secs};
use crate::ui::inspector::free_chunk_place;
use crate::ui::{
    MIN_WIDTH_FOR_INSPECTOR, addr_text, address_digits, dim, draw_lines, fit, message, note_rows, thread_label,
};

/// The result of a pointer scan: who points into a range, or the blocks a leak
/// scan found unreachable.
pub(super) fn draw_findings(f: &mut Frame, area: Rect, app: &App) {
    let Some(view) = &app.findings else { return };
    let height = area.height.saturating_sub(2) as usize;
    let heap = app.live().heap();
    let (own, all) = address_digits(app.live());
    let aw = if area.width < MIN_WIDTH_FOR_INSPECTOR { own } else { all };
    let keys = if view.is_empty() { "Esc: back" } else { "j k: select · Enter: go there · Esc: back" };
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
                "The program is stopped while memlive searches its memory. This usually takes a few milliseconds, and \
                 1 second at most.",
            ),
        ),
        FindingsState::Failed(why) => (format!(" {what} "), message(area, &format!("failed: {why}"))),
        FindingsState::Done(Found::Pointers(found)) if found.hits.is_empty() => (
            format!(" {what} · 0 found · {keys} "),
            message(
                area,
                "memlive found no pointers to this memory. If the program has a live block here, it has probably lost \
                 the block, which is a leak. memlive cannot recognize an address that the program keeps in a different \
                 form.",
            ),
        ),
        FindingsState::Done(Found::Pointers(found)) => {
            let lines = found
                .hits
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
            let more = if found.more { "more than " } else { "" };
            (format!(" {what} · {more}{} found · {keys} ", found.hits.len()), lines)
        }
        FindingsState::Done(Found::Leaks(r)) => {
            let bytes = |blocks: &[(u64, u64)]| format_size_short(blocks.iter().map(|(s, e)| e - s).sum());
            let (lost, others) = r.unreachable.split_at(r.with_them.len().min(r.unreachable.len()));
            let now = app.timeline.within(app.live().last_ts_ns());
            let blocks = counted(r.blocks as u64, "block");
            let mut lines: Vec<Line> = r
                .unreachable
                .iter()
                .enumerate()
                .map(|(i, &(s, e))| {
                    // What else leaked, where something did.
                    let with = match r.with_them.get(i) {
                        _ if others.is_empty() => Span::raw(""),
                        Some(with_it) if with_it.blocks > 0 => {
                            Span::raw(format!("+ {:>5} with it  ", format_size_short(with_it.bytes)))
                        }
                        Some(_) => Span::raw(" ".repeat(17)),
                        None => Span::styled(format!("{:<17}", "with another"), dim()),
                    };
                    let (site, age) = match heap.at(s).filter(|_| app.core.is_none()) {
                        Some((_, al)) => (
                            short_name(&site_name(heap, al.stack)).to_string(),
                            format!("{:.1}s old", now.saturating_sub(al.born_ns) as f64 / 1e9),
                        ),
                        None => (String::new(), String::new()),
                    };
                    Line::from(vec![
                        Span::styled(format!("{s:0aw$x} "), Style::new().fg(Color::White)),
                        Span::raw(format!("{:>7}  ", format_size_short(e - s))),
                        with,
                        Span::raw(format!("{site}  ")),
                        Span::styled(age, dim()),
                    ])
                })
                .collect();
            if lines.is_empty() {
                let then = match app.core {
                    None => {
                        "memlive found no leak: the program still points to every block that memlive knows. Its memory \
                         can still grow, because a program can keep blocks that it no longer needs. Press 3 to open \
                         the Sites tab, where ↗ marks the functions whose memory keeps growing."
                    }
                    Some(_) => {
                        "memlive found no leak: the program still pointed to every block that memlive knows. It can \
                         still have kept blocks that it no longer needed."
                    }
                };
                lines = message(area, then);
            }
            let leaked = match others {
                _ if r.unreachable.is_empty() => format!("no leak in {blocks}"),
                [] => format!("nothing points to {} of {blocks} ({})", lost.len(), bytes(lost)),
                _ => format!(
                    "the program lost {} of {blocks} ({}) · {} leaked with {}",
                    lost.len(),
                    bytes(lost),
                    bytes(others),
                    if lost.len() == 1 { "it" } else { "them" }
                ),
            };
            (
                format!(
                    " {what} · {leaked} · searched {} of data and {} of blocks{} · {keys} ",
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
    let notes = notes(app, &view.state).into_iter();
    let notes = notes.map(|text| Line::styled(format!(" {text}"), Style::new().fg(Color::Yellow)));
    let mut rows = fit::indented(notes.collect(), area.width.saturating_sub(2));
    // The list keeps a few rows on the smallest screen.
    rows.truncate(height.saturating_sub(3));
    let inner = area.inner(Margin::new(1, 1));
    let list = Rect { y: inner.y + rows.len() as u16, height: inner.height.saturating_sub(rows.len() as u16), ..inner };
    let height = height - rows.len();
    let first = app.lists.borrow_mut().first_row(List::Findings, view.selected, height, view.len());
    note_rows(app, list, List::Findings, first..view.len());
    let lines = lines
        .into_iter()
        .enumerate()
        .skip(first)
        .take(height)
        .map(|(i, l)| if i == view.selected && !view.is_empty() { l.style(Style::new().reversed()) } else { l });
    rows.extend(lines);
    draw_lines(f, area, title, rows);
}

/// What the scan did not search, and what that means for its result, each in a
/// sentence or two.
fn notes(app: &App, state: &FindingsState) -> Vec<String> {
    let unknown = if app.core.is_some() { NOT_IN_THE_CORE_FILE } else { "in an unknown state" };
    let mut out = Vec::new();
    match state {
        FindingsState::Done(Found::Pointers(found)) => {
            if found.more {
                out.push(format!("There are more pointers. memlive only lists the first {}.", found.hits.len()));
            }
            let may_be =
                if found.hits.is_empty() { "There may be pointers there." } else { "There may be more there." };
            if found.late > 0 {
                out.push(format!(
                    "memlive did not search {} that is in RAM, because it stops the program for {} at most. {may_be}",
                    format_size(found.late),
                    counted(SCAN_BUDGET.as_secs(), "second")
                ));
            }
            out.extend(not_searched(found.left_out, unknown).map(|text| format!("{text}. {may_be}")));
        }
        // Where every block is pointed to, more pointers change nothing.
        FindingsState::Done(Found::Leaks(r)) if !r.unreachable.is_empty() => {
            out.extend(not_searched(r.left_out, unknown).map(|text| {
                format!("{text}. If only that memory points to a block, the block is in this list but still in use.")
            }));
        }
        _ => {}
    }
    out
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
        Body::Free { addr, size, stack } => {
            let size = size.map(format_size_short).unwrap_or_default();
            ("free  ", Color::Red, format!("{addr:0aw$x} {size:>7} {who:<8} {}", site(*stack)))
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
    use mlv_core::leaks::Held;
    use mlv_core::pointers::{Holder, PointerHit, Pointers, Reachability};
    use mlv_core::search::LeftOut;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::app::{FindingsView, TargetSummary};
    use crate::spots::Spot;

    /// What a scan did not search is said above its list, in lines that fit, and
    /// what that means for the result. The list keeps the rows below, and a
    /// click finds them there.
    #[test]
    fn what_was_not_searched_stands_above_the_list() {
        let drawn = |found: Found| {
            let mut app = App::new(TargetSummary::default());
            let what = match &found {
                Found::Pointers(_) => FindingsKind::WhoPoints { start: 0x1000, end: 0x1040 },
                Found::Leaks(_) => FindingsKind::Leaks,
            };
            app.findings = Some(FindingsView { what, state: FindingsState::Done(found), selected: 0 });
            let mut term = Terminal::new(TestBackend::new(80, 12)).unwrap();
            term.draw(|f| draw_findings(f, f.area(), &app)).unwrap();
            let rows: Vec<String> = (0..12)
                .map(|y| (1..79).map(|x| term.backend().buffer()[(x, y)].symbol()).collect::<String>())
                .collect();
            (rows, app)
        };
        let hits: Vec<PointerHit> =
            (0..3).map(|i| PointerHit { holder: Holder::Memory(0x5000 + 8 * i), value: 0x1000 }).collect();
        let left_out = LeftOut { swapped: 3 << 20, ..LeftOut::default() };
        let found = Pointers { hits: hits.clone(), late: 5 << 30, left_out, ..Pointers::default() };
        let (rows, app) = drawn(Found::Pointers(found));
        assert!(rows[0].contains("· 3 found ·"), "{rows:#?}");
        let first = rows.iter().position(|r| r.contains("5000 holds 0x1000")).expect("the list");
        let notes = rows[1..first].iter().map(|r| r.trim()).collect::<Vec<_>>().join(" ");
        assert_eq!(
            notes,
            "memlive did not search 5 GiB that is in RAM, because it stops the program for 1 second at most. There may \
             be more there. memlive did not search 3 MiB that is swapped out. There may be more there."
        );
        let row_at = |y: usize| app.spots.borrow().at(5, y as u16).map(|(_, spot)| spot);
        assert_eq!([0, 2].map(|i| row_at(first + i)), [0, 2].map(|i| Some(Spot::Row(List::Findings, i))));
        assert_eq!(row_at(first - 1), None, "a note is no row of the list");

        // All of it was searched, up to the pointers there was room for.
        let (rows, _) = drawn(Found::Pointers(Pointers { hits: hits.clone(), more: true, ..Pointers::default() }));
        assert!(rows[0].contains("more than 3 found"), "{rows:#?}");
        assert!(rows[1].contains("There are more pointers. memlive only lists the first 3."), "{rows:#?}");
        let (rows, _) = drawn(Found::Pointers(Pointers { left_out, ..Pointers::default() }));
        let text = rows[1..].iter().map(|r| r.trim()).collect::<Vec<_>>().join(" ");
        assert!(text.contains("3 MiB that is swapped out. There may be pointers there. memlive found no"), "{text}");
        let (rows, _) = drawn(Found::Pointers(Pointers { hits, ..Pointers::default() }));
        assert!(rows[1].contains("5000 holds 0x1000"), "{rows:#?}");

        // A leak scan's says why a block in the list may be in use, if there is one.
        let leaks = |unreachable: Vec<(u64, u64)>| {
            let with_them = vec![Held::default(); unreachable.len()];
            Reachability { unreachable, with_them, blocks: 2, left_out, ..Reachability::default() }
        };
        let (rows, _) = drawn(Found::Leaks(leaks(vec![(0x7000, 0x7020)])));
        assert!(rows[0].contains("leak scan · nothing points to 1 of 2 blocks (32B)"), "{rows:#?}");
        let text = rows[1..].iter().map(|r| r.trim()).collect::<Vec<_>>().join(" ");
        assert!(text.contains("swapped out. If only that memory points to a block, the block is in this"), "{text}");
        // Where it found none, what that means, in place of the list.
        let (rows, _) = drawn(Found::Leaks(leaks(Vec::new())));
        assert!(!rows.iter().any(|r| r.contains("did not search")), "{rows:#?}");
        assert!(rows[0].contains("leak scan · no leak in 2 blocks"), "{rows:#?}");
        let text = rows[1..].iter().map(|r| r.trim()).collect::<Vec<_>>().join(" ");
        let means = "memlive found no leak: the program still points to every block that memlive knows. Its memory can \
                     still grow, because a program can keep blocks that it no longer needs. Press 3 to open the Sites \
                     tab, where ↗ marks the functions whose memory keeps growing.";
        assert!(text.starts_with(means), "{text}");

        // The blocks that were lost, with what leaked with each, then the rest.
        let with_them = vec![Held { bytes: 6000, blocks: 2 }, Held::default()];
        let unreachable = vec![(0x7000, 0x7010), (0x9000, 0x9040), (0x5000, 0x5a00), (0x6000, 0x6d70)];
        let (rows, _) =
            drawn(Found::Leaks(Reachability { unreachable, with_them, blocks: 9, ..Reachability::default() }));
        assert!(rows[0].contains("the program lost 2 of 9 blocks (80B) · 5.9K leaked with them"), "{rows:#?}");
        let list: Vec<&str> = rows[1..5].iter().map(|r| r.trim().trim_start_matches('0')).collect();
        let expected = [
            "7000     16B  +  5.9K with it",
            "9000     64B",
            "5000    2.5K  with another",
            "6000    3.4K  with another",
        ];
        assert_eq!(list, expected);
    }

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
                state: FindingsState::Done(Found::Pointers(Pointers {
                    hits: vec![PointerHit { holder: Holder::Register { tid: 7, reg }, value: 0x1008 }],
                    ..Pointers::default()
                })),
                selected: 0,
            });
            let mut term = Terminal::new(TestBackend::new(80, 5)).unwrap();
            term.draw(|f| draw_findings(f, f.area(), &app)).unwrap();
            let text: String = term.backend().buffer().content().iter().map(|c| c.symbol()).collect();
            assert!(text.contains(&format!("{name} holds 0x1008")), "{arch}: {text}");
        }
    }
}
