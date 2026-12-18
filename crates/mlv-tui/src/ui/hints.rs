//! The hint line under the screen: the keys of what is shown, as many as
//! fit, the least useful left out first, and the way to Help always last.

use crate::app::{App, Tab};
use crate::ui::MIN_WIDTH_FOR_INSPECTOR;
use crate::ui::fit::drop_to_fit;

/// A key and what it does, with its rank: when the line is too narrow,
/// hints of a higher rank are left out first. They are shown in the order
/// given.
type Hint = (u8, &'static str, &'static str);

/// The hint always shown, last: the way to Help, or on Help the way back.
fn pinned(app: &App) -> (&'static str, &'static str) {
    if app.tab == Tab::Help && app.time_view.is_none() { ("? Esc", "back") } else { ("?", "help") }
}

/// The keys of what is shown on a terminal `width` columns wide, in the
/// order shown.
fn hints(app: &App, width: u16) -> Vec<Hint> {
    let mut list = hints_of_a_program(app, width);
    if let Some(core) = &app.core {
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
                    vec![(1, "j k", "select"), (2, "Enter", "its frame on the map"), (3, "h", "leave the stack")]
                }
                None => [&list[..2], &[(2, "l", "into its stack"), (5, "r", "registers")], &list[2..]].concat(),
            };
        }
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
            (8, "Home End", "ends"),
            (2, "+ -", "zoom"),
            (5, "0", "whole session"),
            (4, "' \"", "marks"),
            (3, "Enter", "show that moment"),
            (7, "a", "scale"),
            (2, "t Esc", "close"),
            (9, "q", "quit"),
        ];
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
            let mut v =
                vec![(1, "hjkl", "move"), (2, "f", "follow pointer"), (3, "Backspace", "back"), (4, "g", "address")];
            if app.following() && app.capturer.is_some() {
                v.push((5, "X", "keep in the recording"));
            }
            v.extend(inspector);
            v.extend([(2, "x Esc", "close"), (6, "q", "quit")]);
            v
        }
        Tab::Map => {
            let mut v = vec![
                (1, "hjkl", "move"),
                (2, "+ -", "zoom"),
                (9, "0", "fit all"),
                (8, "Z", "fit mapping"),
                (10, "[ ]", "mapping"),
                (3, "g", "go to"),
                (11, "v", "select"),
                (4, "c", "color"),
                (13, "o", "shade"),
                (14, "f", "bars"),
                (15, "b", "contour"),
                (16, "D", "dense"),
                (17, "#", "hilbert"),
            ];
            v.extend(inspector);
            v.extend([(5, "x", "hex"), (12, "t", "timeline"), (7, "space", "pause"), (6, "q", "quit")]);
            v
        }
        Tab::Mappings => {
            vec![
                (1, "j k", "select"),
                (2, "Enter", "show on map"),
                (3, "s", "sort"),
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
            (8, "Tab", "next tab"),
            (5, "q", "quit"),
        ],
        Tab::Threads => {
            vec![(1, "j k", "select"), (2, "Enter", "its stack on the map"), (4, "Tab", "next tab"), (3, "q", "quit")]
        }
        Tab::Events if app.findings.is_some() => vec![
            (1, "j k", "select"),
            (2, "Enter", "show it"),
            (3, "Esc", "back to the log"),
            (5, "Tab", "next tab"),
            (4, "q", "quit"),
        ],
        Tab::Events if app.biography.is_some() => vec![
            (1, "j k", "select"),
            (2, "Enter", "that moment"),
            (3, "B Esc", "back to the log"),
            (4, "f", "filter"),
            (6, "Tab", "next tab"),
            (5, "q", "quit"),
        ],
        Tab::Events => {
            let mut v = vec![(1, "j k", "scroll"), (2, "f", "filter"), (3, "B", "biography")];
            if !app.events.filter.is_empty() {
                v.push((4, "Esc", "clear the filter"));
            }
            v.extend([(6, "Tab", "next tab"), (5, "q", "quit")]);
            v
        }
        Tab::Stats => vec![(1, "W", "walk the heap"), (3, "Tab", "next tab"), (2, "q", "quit")],
        Tab::Malloc => vec![(1, "↑ ↓", "arena"), (2, "W", "walk the heap"), (4, "Tab", "next tab"), (3, "q", "quit")],
        Tab::Help => vec![(1, "j k", "scroll"), (3, "Tab", "next tab"), (2, "q", "quit")],
    }
}

/// The hint line for a width of `width` columns: " hjkl move  + - zoom …
/// ? help".
pub(super) fn line(app: &App, width: u16) -> String {
    let item = |keys: &str, what: &str| format!(" {keys} {what} ");
    let mut items: Vec<(u8, String)> = hints(app, width).iter().map(|h| (h.0, item(h.1, h.2))).collect();
    let (keys, what) = pinned(app);
    items.push((0, item(keys, what)));
    drop_to_fit(&mut items, width as usize, |items| items.iter().map(|(_, i)| i.chars().count()).sum());
    items.into_iter().map(|(_, i)| i).collect::<String>().trim_end().to_string()
}
