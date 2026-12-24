//! What keeps the program's memory alive: the list of its variables by name, the
//! stacks of its threads, and the blocks that leaked, those that keep the most
//! first (see `app::keepers`); and in the inspector the way from one of them to a
//! block.

use mlv_core::leaks::Held;
use mlv_core::leaks::keepers::{Keeper, Kept};
use mlv_core::pointers::Reachability;
use mlv_core::units::{counted, format_size_short};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use crate::app::keepers::{KeptRow, row};
use crate::app::{App, FindingsView, NOT_IN_THE_CORE_FILE, not_searched};
use crate::heapview::{CellBlock, sees_calls, site_text, untraced};
use crate::lists::List;
use crate::ui::inspector::kv;
use crate::ui::table::{Column, ListRow, Listing, Rest, draw_listing_with, rows_shown};
use crate::ui::{clip, count_text, dim, draw_lines, fit, message, thread_label};

/// Columns of a count of blocks.
const BLOCKS: u16 = 8;

/// The rows that what is said of the selected one takes at least, so that the
/// list does not move with the selection.
const EXPLAINED: usize = 2;

/// What keeps a block that leaked.
const LEAKED: &str = "nothing: these blocks leaked";

/// The last part of a file's path.
fn file(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// What a keeper is called.
pub(crate) fn name(app: &App, keeper: &Keeper) -> String {
    match keeper {
        Keeper::Variable { name, .. } => name.to_string(),
        Keeper::Data { path } => format!("data of {}", file(path)),
        Keeper::Storage { tid } => format!("thread-local storage of thread {}", thread_label(app, *tid)),
        Keeper::Mapped => "other memory of the program".into(),
        Keeper::Unknown => "memory in no known block".into(),
        Keeper::Stack { tid: Some(tid) } => format!("stack of thread {}", thread_label(app, *tid)),
        Keeper::Stack { tid: None } => "stack that the program was started with".into(),
        Keeper::Registers { tid } => format!("registers of thread {}", thread_label(app, *tid)),
        Keeper::Ended => "threads that have ended".into(),
        Keeper::NotLookedFor => "unknown: mapped just before the scan".into(),
    }
}

/// What a row means, in a sentence or two.
fn explained(row: KeptRow) -> String {
    let keeper = match row {
        KeptRow::Keeper(kept) => &kept.keeper,
        KeptRow::Leaked => {
            return "Nothing points to these blocks any more, so the program can no longer free them. Enter: list them."
                .into();
        }
    };
    match keeper {
        Keeper::Variable { name, path, start, end } => {
            let size = counted(end - start, "byte");
            format!("{name} is a variable of {}: {size} at {start:#x}.", file(path))
        }
        Keeper::Data { path } => format!("memlive cannot tell which variable of {} this is.", file(path)),
        Keeper::Storage { .. } => {
            "These are the variables that this thread has for itself (thread_local), and what glibc keeps for it."
                .into()
        }
        Keeper::Mapped => {
            "The pointers are in memory that belongs to no file, no thread and no block of the heap that memlive knows."
                .into()
        }
        Keeper::Unknown => "memlive does not know every block of the heap. These pointers are in a part that it does \
                            not know: in a block, or in free memory."
            .into(),
        Keeper::Stack { .. } => {
            "Functions that have not returned yet keep these blocks. A block that a variable keeps too counts only \
             there."
                .into()
        }
        Keeper::Registers { .. } => "Only a register of this thread points to these blocks.".into(),
        Keeper::Ended => "glibc keeps the memory of these threads for new ones. What it notes there, like the value \
                          that a thread returned, points to these blocks."
            .into(),
        Keeper::NotLookedFor => "The program had mapped this memory just before the scan, so memlive did not look for \
                                 pointers to these blocks."
            .into(),
    }
}

/// Which parts of the heap the scan `r` left out of its own walk, and why, in a
/// sentence that follows another.
fn left_out(app: &App, r: &Reachability) -> String {
    let walk = app.live().heap().malloc.as_ref().filter(|walk| walk.ts_ns == r.at_ns);
    match walk.map_or(&[][..], |walk| &walk.skipped[..]) {
        [] => String::new(),
        [part] => format!(" It left out {part}."),
        [part, others @ ..] => {
            format!(" It left out {part} (and {}: see Help).", counted(others.len() as u64, "more part"))
        }
    }
}

/// What makes the figures uncertain, each in a sentence or two.
fn doubts(app: &App, r: &Reachability) -> Vec<String> {
    let (keepers, mut out) = (&r.keepers, Vec::new());
    if !keepers.glibcs {
        out.push(
            "The program does not use glibc's malloc. The records of its own allocator point to blocks too, and \
             memlive cannot tell them from the program's pointers. So \"only it\" can be too low, and a leak can stay \
             hidden."
                .to_string(),
        );
    }
    if !keepers.all_known {
        let heap = app.live().heap();
        let (why, what_to_do) = if app.core.is_none() && !sees_calls(app.live()) {
            // The scan has walked it itself. Another walk would do no better.
            (String::new(), left_out(app, r))
        } else {
            // Only glibc's heap can be walked, and that of a core file has been. A walk adds
            // none of the blocks that are left out.
            let left_out = heap.omitted();
            let walk = match heap.last_walk {
                _ if app.core.is_some() || !keepers.glibcs => "",
                _ if left_out.is_some() && heap.knows_older_blocks() => "",
                Some(walk) if walk.skipped > 0 => " Walk the whole heap (A), then press R again.",
                _ => " Walk the heap (W), then press R again.",
            };
            (left_out.map_or(String::new(), |left_out| format!(" ({left_out})")), walk.to_string())
        };
        out.push(format!(
            "memlive does not know every block of the heap{why}, so a variable can keep more than this list \
             says.{what_to_do}"
        ));
    }
    let unknown = if app.core.is_some() { NOT_IN_THE_CORE_FILE } else { "in an unknown state" };
    // Where every block is pointed to, more pointers cannot show one to be in use.
    if keepers.leaked.blocks > 0
        && let Some(text) = not_searched(r.left_out, unknown)
    {
        out.push(format!("{text}. If only that memory points to a block, it counts as leaked but is still in use."));
    }
    out
}

/// The list, as the scan found it.
pub(super) fn draw(f: &mut Frame, area: Rect, app: &App, view: &FindingsView, r: &Reachability) {
    let keepers = &r.keepers;
    if view.is_empty() {
        let text = match keepers.all_known {
            true => "The program had no block in use when memlive looked.".to_string(),
            false => format!("memlive knew of no block in use when it looked.{}", left_out(app, r)),
        };
        return draw_lines(f, area, " what keeps the memory · Esc: back ".into(), message(area, &text));
    }
    let width = area.width.saturating_sub(2);
    let yellow = Style::new().fg(Color::Yellow);
    let mut notes: Vec<Line> =
        doubts(app, r).into_iter().map(|text| Line::styled(format!(" {text}"), yellow)).collect();
    let Held { bytes, blocks } = keepers.shared;
    if blocks > 0 {
        let shared =
            format!(" More than one of these keep {} in {}.", format_size_short(bytes), counted(blocks, "block"));
        notes.push(Line::raw(shared));
    }
    let mut notes = fit::indented(notes, width);
    let about = view.kept_row().map(|row| Line::raw(format!(" {}", explained(row))));
    let mut about = fit::indented(about.into_iter().collect(), width);
    about.resize(about.len().max(EXPLAINED), Line::raw(""));
    // The list keeps a few rows on the smallest screen.
    notes.truncate(rows_shown(area.height, about.len()).saturating_sub(3));
    notes.extend(about);

    let stopped = match app.core {
        Some(_) => String::new(),
        None => format!(" · program stopped for {:.1} ms", r.stopped_ns as f64 / 1e6),
    };
    let live = format!("{} in {}", format_size_short(keepers.live.bytes), counted(keepers.live.blocks, "block"));
    let leaked = match keepers.leaked.blocks {
        0 if keepers.all_known && keepers.glibcs => "nothing leaked".to_string(),
        0 => "no leaks found".to_string(),
        blocks => format!("{blocks} leaked"),
    };
    let keys = "Enter: go there · Esc: back · j k: select";
    let title = format!(" what keeps the memory · {live}, {leaked}{stopped} · {keys} ");
    let columns = vec![
        Column::new(0, "keeps alive", 11, 7),
        Column::new(0, "only it", 8, 7),
        Column::new(1, "blocks", BLOCKS, BLOCKS),
        Column::names("held by", 24, 30),
    ];
    let (len, room) = (view.len(), rows_shown(area.height, notes.len()));
    let first = app.lists.borrow_mut().first_row(List::Findings, view.selected, room, len);
    let shown = (first..len.min(first + room)).filter_map(|i| row(keepers, i));
    let rows: Vec<ListRow> = shown
        .map(|row| {
            let (all, only, name) = match row {
                KeptRow::Keeper(kept) => (kept.all, format_size_short(kept.only.bytes), name(app, &kept.keeper)),
                KeptRow::Leaked => (keepers.leaked, String::new(), LEAKED.to_string()),
            };
            let of = match row {
                KeptRow::Keeper(Kept { keeper: Keeper::Variable { path, .. }, .. }) => format!("  {}", file(path)),
                _ => String::new(),
            };
            let cells = vec![
                Line::from(format_size_short(all.bytes)),
                Line::from(only),
                Line::from(count_text(all.blocks, BLOCKS.into())),
                Line::from(vec![Span::raw(name), Span::styled(of, dim())]),
            ];
            ListRow { cells, style: Style::new() }
        })
        .collect();
    let more = len - first - rows.len();
    let selected = Some(view.selected.saturating_sub(first));
    let listing = Listing { title, list: Some(List::Findings), columns, rows, selected };
    draw_listing_with(f, area, app, listing, Rest { notes, from: Some(first), more });
}

/// For the inspector: what keeps block `b` alive, by the latest leak scan, and the
/// blocks on the shortest way there, each of which points into the next. In the
/// middle of a long way, only their number is told, so that `most` have a row.
pub(super) fn way_lines(app: &App, b: &CellBlock, width: usize, most: usize) -> Vec<Line<'static>> {
    let Some(scan) = app.scan_of(b.addr, b.born_ns).filter(|_| b.pool.is_none()) else { return Vec::new() };
    let when = match app.core {
        Some(_) => String::new(),
        None => format!(" at +{:.1}s", app.timeline.rel(scan.at_ns)),
    };
    let by = scan.keepers.of(b.addr);
    let Some(way) = scan.keepers.chain(b.addr) else {
        let leaked = by.is_some_and(|by| by.is_empty());
        return leaked.then(|| kv("held by", format!("nothing{when}: it leaked"))).into_iter().collect();
    };
    let Some(kept) = scan.keepers.kept.get(way.keeper) else { return Vec::new() };
    let mut who = name(app, &kept.keeper);
    if let (Keeper::Variable { start, .. }, Some(at)) = (&kept.keeper, way.at)
        && at > *start
    {
        who.push_str(&format!("+{:#x}", at - start));
    }
    if let Some(others) = by.map(|by| by.len().saturating_sub(1)).filter(|&others| others > 0) {
        who.push_str(&format!(" and {others} more"));
    }
    let heap = app.live().heap();
    let row = |&at: &u64| {
        let what = match heap.at(at).filter(|(start, al)| *start == at && al.born_ns <= scan.at_ns) {
            Some((_, al)) if untraced(al.stack) => format!("{} at {at:#x}", format_size_short(al.size)),
            Some((_, al)) => format!("{} {}", format_size_short(al.size), site_text(heap, al.stack)),
            None => format!("{at:#x}, freed since"),
        };
        kv("", clip(&format!("→ {what}"), width.saturating_sub(8)))
    };
    let between = way.blocks.split_last().map_or(&[][..], |(_, before)| before);
    let mut lines = vec![kv("held by", format!("{who}{when}"))];
    match between.len().checked_sub(most) {
        None | Some(0) => lines.extend(between.iter().map(row)),
        Some(_) => {
            let ends = most / 2;
            lines.extend(between[..ends].iter().map(row));
            lines.push(kv("", format!("→ … {}", counted((between.len() - 2 * ends) as u64, "more block"))));
            lines.extend(between[between.len() - ends..].iter().map(row));
        }
    }
    if !between.is_empty() {
        lines.push(kv("", "→ this block"));
    }
    lines
}
