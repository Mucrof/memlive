//! The hint line under the screen: the keys of what is shown, as many as
//! fit, the least useful left out first, and the way to Help always last.

use ratatui::Frame;
use ratatui::crossterm::event::KeyCode;
use ratatui::layout::Rect;
use ratatui::text::Line;
use ratatui::widgets::Paragraph;

use crate::app::{App, EscDoes, Tab};
use crate::spots::Spot;
use crate::tour::presses;
use crate::ui::fit::drop_to_fit;
use crate::ui::{MIN_WIDTH_FOR_INSPECTOR, dim, heap, ripples};

/// A key and what it does, with its rank: when the line is too narrow,
/// hints of a higher rank are left out first. They are shown in the order
/// given.
pub(super) type Hint = (u8, &'static str, &'static str);

/// The one key here that is pressed with another.
const AGAIN: &str = "Ctrl+R";

/// The hint always shown, last: the way to Help, or on Help the way back.
fn pinned(app: &App, width: u16) -> (&'static str, &'static str) {
    // On a narrower screen, it leaves the place of other hints to them.
    let back = app.way_back().filter(|_| width >= 100).unwrap_or("back");
    match app.esc() {
        _ if app.tab != Tab::Help || app.time_view.is_some() || app.ram_view.is_some() => ("?", "help"),
        EscDoes::WholeHelp => ("?", back),
        _ => ("? Esc", back),
    }
}

/// The keys of what is shown on a terminal `width` columns wide, in the
/// order shown.
fn hints(app: &App, width: u16) -> Vec<Hint> {
    let mut list = hints_of_a_program(app, width);
    if let Some(core) = app.core.as_ref().filter(|_| app.ripple_shown().is_none()) {
        // What it answers only with why it cannot.
        list.retain(|&(_, keys, _)| !matches!(keys, "o" | "t" | "space" | "W" | "d" | "B" | "X"));
        if app.tab == Tab::Sites || app.tab == Tab::Events && app.findings.is_none() {
            // It lists nothing.
            list.retain(|&(_, keys, _)| matches!(keys, "Tab" | "q"));
        }
        if app.tab == Tab::Map && app.hex.is_none() && !app.inspector.open && core.start.is_some() {
            list.insert(0, (2, "E", "crash"));
        }
        if app.tab == Tab::Threads {
            list = match app.threads.in_stack {
                Some(_) => {
                    vec![
                        (1, "j k", "select"),
                        (2, "Enter", "show its frame on the map"),
                        (3, "h", "leave the stack"),
                        (4, "y", "copy"),
                    ]
                }
                None => [&list[..2], &[(2, "l", "open its stack"), (5, "r", "registers")], &list[2..]].concat(),
            };
        }
    }
    if let Some(what) = app.esc_hint().filter(|_| pinned(app, width).0 == "?") {
        let last = list.iter().position(|&(_, keys, _)| keys == "q").unwrap_or(list.len());
        list.insert(last, (1, "Esc", what));
    }
    if app.offers_again {
        // Quitting is what else one does then.
        list.iter_mut().filter(|(_, keys, _)| *keys == "q").for_each(|(rank, ..)| *rank = 1);
        list.insert(0, (1, AGAIN, "start again"));
    }
    list
}

/// The keys of what is shown of a running program, or a recording of one.
fn hints_of_a_program(app: &App, width: u16) -> Vec<Hint> {
    // Beside the map or the bytes, the inspector needs no key.
    let inspector = (width < MIN_WIDTH_FOR_INSPECTOR).then_some((2, "e", "inspector"));
    if app.time_view.is_some() {
        return vec![
            (1, "h l", "cursor"),
            (6, "H L", "×8"),
            (8, "Home End", "start, end"),
            (2, "+ -", "zoom"),
            (5, "0", "whole session"),
            (4, "' \"", "marks"),
            (3, "Enter", "go to that moment"),
            (7, "a", "scale"),
            (2, "t Esc", "close"),
            (9, "q", "quit"),
        ];
    }
    if let Some(view) = &app.ram_view {
        let page = view.cell_bytes() == mlv_core::pages::PAGE_SIZE;
        let close = if view.is_open { ("e Esc", "close") } else { ("r Esc", "close") };
        let mut list = vec![
            (1, "hjkl", "move"),
            (2, "+ -", "zoom"),
            (4, "0", "all of the RAM"),
            (3, "Enter", if page { "show the page on the map" } else { "zoom in" }),
            (2, close.0, close.1),
        ];
        list.extend((width < MIN_WIDTH_FOR_INSPECTOR && !view.is_open).then_some((5, "e", "inspector")));
        list.extend([(7, "* _", "larger cells"), (6, "q", "quit")]);
        return list;
    }
    match app.tab {
        Tab::Map if app.inspector.open => vec![
            (1, "j k", "scroll"),
            (3, "h l", if app.hex.is_some() { "previous, next byte" } else { "previous, next cell" }),
            (4, "i", "next block"),
            (5, "c", "color"),
            (2, "e Esc", "back"),
            (6, "q", "quit"),
        ],
        Tab::Map if app.hex.is_some() => {
            let mut v = vec![
                (1, "hjkl", "move"),
                (2, "f", "follow pointer"),
                (3, "Backspace", "back"),
                (4, "g", "go to"),
                (7, "y", "copy"),
            ];
            if app.following() && app.capturer.is_some() {
                v.push((5, "X", "save to the recording"));
            }
            v.extend(inspector);
            let closes = if app.esc() == EscDoes::CloseHex { "x Esc" } else { "x" };
            v.extend([(2, closes, "close"), (6, "q", "quit")]);
            v
        }
        Tab::Map => {
            if let Some(ripple) = app.ripple_shown() {
                return ripples::hints(ripple, inspector);
            }
            let mut v = vec![
                (1, "hjkl", "move"),
                (2, "+ -", "zoom"),
                (9, "0", "fit all"),
                (8, "Z", "fit mapping"),
                (10, "[ ]", "mapping"),
                (3, "g", "go to"),
                (11, "v", "select"),
                (12, "* _", "larger cells"),
                (13, "y", "copy"),
                (4, "c", "color"),
                (13, "o", "shade"),
                (14, "f", "bars"),
                (15, "b", "outlines"),
                (16, "D", "dense"),
            ];
            v.extend(match app.grid.packed {
                true => vec![(13, "U", "whole address space")],
                false => vec![(17, "#", "hilbert"), (13, "U", app.packed_name())],
            });
            v.extend(inspector);
            v.extend([(5, "x", "hex"), (12, "t", "timeline"), (7, "space", "pause"), (6, "q", "quit")]);
            v
        }
        Tab::Mappings => {
            vec![
                (1, "j k", "select"),
                (2, "Enter", "show on map"),
                (3, "s", "sort"),
                (6, "y", "copy"),
                (5, "Tab", "next tab"),
                (4, "q", "quit"),
            ]
        }
        Tab::Sites => vec![
            (1, "j k", "select"),
            (2, "Enter", "show on map"),
            (3, "s", "sort"),
            (4, "l h", "call paths"),
            (6, "d", "baseline"),
            (7, "R", "leak scan"),
            (9, "y", "copy"),
            (8, "Tab", "next tab"),
            (5, "q", "quit"),
        ],
        Tab::Threads => {
            vec![
                (1, "j k", "select"),
                (2, "Enter", "show its stack on the map"),
                (5, "y", "copy"),
                (4, "Tab", "next tab"),
                (3, "q", "quit"),
            ]
        }
        Tab::Events if app.findings.as_ref().is_some_and(|f| f.kept().is_some()) => vec![
            (1, "j k", "select"),
            (2, "Enter", "go there"),
            (3, "s", "show its blocks on the map"),
            (7, "y", "copy"),
            (6, "Tab", "next tab"),
            (5, "q", "quit"),
        ],
        Tab::Events if app.findings.is_some() => vec![
            (1, "j k", "select"),
            (2, "Enter", "go there"),
            (6, "y", "copy"),
            (5, "Tab", "next tab"),
            (4, "q", "quit"),
        ],
        Tab::Events if app.biography.is_some() => vec![
            (1, "j k", "select"),
            (2, "Enter", "go to that moment"),
            (4, "f", "filter"),
            (7, "y", "copy"),
            (6, "Tab", "next tab"),
            (5, "q", "quit"),
        ],
        Tab::Events => vec![
            (1, "j k", "scroll"),
            (2, "f", "filter"),
            (3, "B", "history"),
            (6, "Tab", "next tab"),
            (5, "q", "quit"),
        ],
        Tab::Heap => {
            let mut v = Vec::new();
            let any_arena = !app.arenas().rows.is_empty();
            if any_arena {
                v.extend([(1, "↑ ↓", "arena"), (2, "Enter", "show it on the map")]);
            }
            if heap::can_walk(app) {
                v.push((3, "W", "walk the heap"));
            }
            if any_arena {
                v.push((6, "y", "copy"));
            }
            v.extend([(5, "Tab", "next tab"), (4, "q", "quit")]);
            v
        }
        Tab::Help => {
            let mut v = vec![(1, "j k", "select")];
            v.extend(app.can_press_line().then_some((2, "Enter", "do it")));
            v.push((2, "/", "search"));
            if app.help.search().is_none() {
                v.push((3, "Home", if app.unread() > 0 { "messages" } else { "top" }));
            }
            v.extend([(5, "Tab", "next tab"), (4, "q", "quit")]);
            v
        }
    }
}

/// Draws the hints that fit in `area`: " hjkl move  + - zoom … ? help".
pub(super) fn draw(f: &mut Frame, area: Rect, app: &App) {
    let mut items: Vec<_> = hints(app, area.width).into_iter().map(|(rank, keys, what)| (rank, (keys, what))).collect();
    items.push((0, pinned(app, area.width)));
    let item = |keys: &str, what: &str| format!(" {keys} {what} ");
    let wide = |(_, (keys, what)): &(u8, (&str, &str))| item(keys, what).chars().count();
    drop_to_fit(&mut items, area.width as usize, |items| items.iter().map(wide).sum());
    let mut text = String::new();
    for (_, (keys, what)) in items {
        note_keys(app, area, text.chars().count() as u16 + 1, keys, what);
        text.push_str(&item(keys, what));
    }
    f.render_widget(Paragraph::new(Line::styled(text.trim_end().to_string(), dim())), area);
}

/// Has a click press the keys that a hint names on `line`: the `keys` from its
/// column `x` on, and after them `what` they do, where that is one thing.
pub(crate) fn note_keys(app: &App, line: Rect, x: u16, keys: &str, what: &str) {
    let note = |from: usize, columns: usize, key: KeyCode| {
        let area = Rect { x: line.x + x + from as u16, width: columns as u16, height: 1, ..line };
        app.note(area.intersection(line), Spot::Key(key));
    };
    if keys == AGAIN {
        let columns = (keys.len() + 1 + what.chars().count()) as u16;
        return app.note(Rect { x: line.x + x, width: columns, height: 1, ..line }.intersection(line), Spot::Again);
    }
    let mut named = Vec::new();
    let mut from = 0;
    for name in keys.split(' ') {
        let columns = name.chars().count();
        match &presses(name)[..] {
            [key] => named.push((from, columns, key.code)),
            // Letters in a row are a key each.
            several => named.extend(several.iter().enumerate().map(|(i, key)| (from + i, 1, key.code))),
        }
        from += columns + 1;
    }
    // Esc beside another key does the same.
    if let [(.., key), rest @ ..] = &named[..]
        && rest.iter().all(|(.., key)| *key == KeyCode::Esc)
    {
        note(from, what.chars().count(), *key);
    }
    named.into_iter().for_each(|(from, columns, key)| note(from, columns, key));
}
