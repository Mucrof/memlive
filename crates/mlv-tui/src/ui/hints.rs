//! The hint line under the screen: the keys of what is shown, as many as
//! fit, the least useful left out first, and the way to Help always last.

use ratatui::Frame;
use ratatui::crossterm::event::KeyCode;
use ratatui::layout::Rect;
use ratatui::text::Line;
use ratatui::widgets::Paragraph;

use crate::app::{App, Tab};
use crate::spots::Spot;
use crate::ui::fit::drop_to_fit;
use crate::ui::{MIN_WIDTH_FOR_INSPECTOR, dim};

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

/// Draws the hints that fit in `area`: " hjkl move  + - zoom … ? help".
pub(super) fn draw(f: &mut Frame, area: Rect, app: &App) {
    let mut items: Vec<_> = hints(app, area.width).into_iter().map(|(rank, keys, what)| (rank, (keys, what))).collect();
    items.push((0, pinned(app)));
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
    let mut named = Vec::new();
    let mut from = 0;
    for name in keys.split(' ') {
        match key_named(name) {
            Some(key) => named.push((from, name.chars().count(), key)),
            // Letters in a row are a key each.
            None => named.extend(name.chars().enumerate().map(|(i, c)| (from + i, 1, KeyCode::Char(c)))),
        }
        from += name.chars().count() + 1;
    }
    // Esc beside another key does the same.
    if let [(.., key), rest @ ..] = &named[..]
        && rest.iter().all(|(.., key)| *key == KeyCode::Esc)
    {
        note(from, what.chars().count(), *key);
    }
    named.into_iter().for_each(|(from, columns, key)| note(from, columns, key));
}

/// The key that the hints call `name`, unless that is several.
fn key_named(name: &str) -> Option<KeyCode> {
    let mut letters = name.chars();
    match (name, letters.next(), letters.next()) {
        ("Enter", ..) => Some(KeyCode::Enter),
        ("Esc", ..) => Some(KeyCode::Esc),
        ("Tab", ..) => Some(KeyCode::Tab),
        ("Backspace", ..) => Some(KeyCode::Backspace),
        ("Home", ..) => Some(KeyCode::Home),
        ("End", ..) => Some(KeyCode::End),
        ("space", ..) => Some(KeyCode::Char(' ')),
        ("↑", ..) => Some(KeyCode::Up),
        ("↓", ..) => Some(KeyCode::Down),
        (_, Some(letter), None) => Some(KeyCode::Char(letter)),
        _ => None,
    }
}
