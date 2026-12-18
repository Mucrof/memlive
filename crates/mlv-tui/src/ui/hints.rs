//! The hint line under the screen: the keys of what is shown, as many as
//! fit, the least useful left out first, and the way to Help always last.

use crate::app::{App, Tab};

/// A key and what it does, with its rank: when the line is too narrow,
/// hints of a higher rank are left out first. They are shown in the order
/// given.
type Hint = (u8, &'static str, &'static str);

/// The hint always shown, last: the way to Help, or on Help the way back.
fn pinned(app: &App) -> (&'static str, &'static str) {
    if app.tab == Tab::Help && app.time_view.is_none() { ("? Esc", "back") } else { ("?", "help") }
}

/// The keys of what is shown, in the order shown.
fn hints(app: &App) -> Vec<Hint> {
    let mut list = hints_of_a_program(app);
    if let Some(core) = &app.core {
        // What it answers only with why it cannot.
        list.retain(|&(_, keys, _)| !matches!(keys, "o" | "t" | "space" | "W" | "d" | "B" | "X"));
        if app.tab == Tab::Map && app.hex.is_none() && core.start.is_some() {
            list.insert(0, (2, "E", "crash"));
        }
    }
    list
}

/// The keys of what is shown of a running program, or a recording of one.
fn hints_of_a_program(app: &App) -> Vec<Hint> {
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
        Tab::Map if app.hex.is_some() => {
            let mut v =
                vec![(1, "hjkl", "move"), (2, "f", "follow pointer"), (3, "Backspace", "back"), (4, "g", "address")];
            if app.following() && app.capturer.is_some() {
                v.push((5, "X", "keep in the recording"));
            }
            v.extend([(2, "x Esc", "close"), (6, "q", "quit")]);
            v
        }
        Tab::Map => vec![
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
            (5, "x", "hex"),
            (12, "t", "timeline"),
            (7, "space", "pause"),
            (6, "q", "quit"),
        ],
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
    let mut list = hints(app);
    let (keys, what) = pinned(app);
    let item = |keys: &str, what: &str| format!(" {keys} {what} ");
    let wide = |s: &str| s.chars().count();
    let mut total = wide(&item(keys, what)) + list.iter().map(|h| wide(&item(h.1, h.2))).sum::<usize>();
    while total > width as usize {
        // The least useful hint left, the last of its rank.
        let Some(i) = (0..list.len()).max_by_key(|&i| (list[i].0, i)) else { break };
        total -= wide(&item(list[i].1, list[i].2));
        list.remove(i);
    }
    list.iter()
        .map(|h| item(h.1, h.2))
        .chain(std::iter::once(item(keys, what)))
        .collect::<String>()
        .trim_end()
        .to_string()
}
