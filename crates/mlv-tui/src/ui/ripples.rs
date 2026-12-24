//! What the ripples that `O` started have reached, in words: at the top of the
//! inspector, and in the strip under a narrow map. And the keys that go with them.

use mlv_core::leaks::Held;
use mlv_core::units::{counted, format_size_short};
use ratatui::style::Stylize;
use ratatui::text::{Line, Span};

use crate::app::{App, NOT_IN_THE_CORE_FILE};
use crate::history::Moment;
use crate::ripple::{Origin, Ripple, Spread};
use crate::ui::fit::Part;
use crate::ui::hints::Hint;
use crate::ui::inspector::kv;
use crate::ui::strip::part;
use crate::ui::{clock, dim};

/// What the ripples started from, before any step.
fn itself(origin: Origin) -> &'static str {
    match origin {
        Origin::Block => "this block",
        Origin::Blocks => "these blocks",
        Origin::Variable => "this variable",
        Origin::Stack => "this stack",
        Origin::Memory => "this memory",
    }
}

/// What all blocks reached are, after the last step. There can be more than memlive
/// goes on to, or than what it could read leads to.
fn everything(ripple: &Ripple, spread: &Spread) -> &'static str {
    match ripple.start.origin {
        _ if spread.found().more => "there are more, but memlive stops here",
        _ if unread_bytes(spread) > 0 => "as far as memlive could read",
        Origin::Blocks if !ripple.all_known => "all they lead to that memlive knows",
        _ if !ripple.all_known => "all it leads to that memlive knows",
        Origin::Block => "this block and all it leads to",
        Origin::Blocks => "these blocks and all they lead to",
        Origin::Variable => "all this variable leads to",
        Origin::Stack => "all this stack leads to",
        Origin::Memory => "all this memory leads to",
    }
}

/// What there is to say where the first step is the last one.
fn nothing(ripple: &Ripple, spread: &Spread) -> String {
    let nothing = match ripple.start.origin {
        Origin::Block => "this block points to no other block",
        Origin::Blocks => "these blocks point to no other blocks",
        Origin::Variable => "this variable points to no block",
        Origin::Stack => "this stack points to no block",
        Origin::Memory => "this memory points to no block",
    };
    let but = match ripple.all_known {
        _ if unread_bytes(spread) > 0 => ", as far as memlive could read",
        false => " that memlive knows",
        true => "",
    };
    format!("{nothing}{but}")
}

fn blocks(held: Held) -> String {
    format!("{}, {}", counted(held.blocks, "block"), format_size_short(held.bytes))
}

/// What there is to say before the first step. Another machine does not tell how far
/// it has come.
fn following(ripple: &Ripple) -> String {
    match ripple.reading() {
        None | Some(0) => "following the pointers…".into(),
        Some(so_far) => format!("following the pointers: {} so far", counted(so_far, "block")),
    }
}

/// The step that came last, by its number, with the blocks that it reached.
fn step(ripple: &Ripple, spread: &Spread) -> String {
    let what = match spread.step() {
        0 => itself(ripple.start.origin).to_string(),
        _ => blocks(spread.newest()),
    };
    format!("{} of {}: {what}", spread.step(), spread.last())
}

/// The blocks reached that the map does not show, and how to see them. The view of
/// what is in RAM has no cell for some, and nothing else brings those on the screen.
fn outside(app: &App, spread: &Spread) -> Option<String> {
    let outside = spread.outside(app.on_screen());
    let blocks = (outside.blocks > 0).then(|| counted(outside.blocks, "block"))?;
    let no_cell = spread.range().is_some_and(|(start, end)| app.shows_all_in_ram(start, end));
    Some(match no_cell {
        true => format!("{blocks} {} (U: map)", app.left_out()),
        false => format!("{blocks} (Z: fit)"),
    })
}

/// How much of the blocks reached was not read, so that where it points is not known.
fn unread_bytes(spread: &Spread) -> u64 {
    let left = spread.found().left_out;
    left.swapped + left.unreadable + left.unknown
}

/// The same, and why it was not.
fn unread(app: &App, ripple: &Ripple, spread: &Spread) -> Vec<String> {
    let left = spread.found().left_out;
    let unknown = match ripple.moment {
        _ if app.core.is_some() => NOT_IN_THE_CORE_FILE,
        Moment::At(_) => "that X had not saved",
        _ => "in an unknown state",
    };
    let why =
        [(left.swapped, "that is swapped out"), (left.unreadable, "that is not readable"), (left.unknown, unknown)];
    let why = why.iter().filter(|(bytes, _)| *bytes > 0);
    why.map(|(bytes, why)| format!("{} {why}", format_size_short(*bytes))).collect()
}

/// How long ago the memory was read, which the program has gone on changing since.
/// That of a core file and what `X` saved stay as they are.
fn read_ago(app: &App, ripple: &Ripple, spread: &Spread) -> Option<String> {
    let goes_on = app.core.is_none() && !matches!(ripple.moment, Moment::At(_));
    goes_on.then(|| format!("{} ago", clock(app, spread.found().at_ns, app.present(), app.present_moves())))
}

/// That the pointers can lead to blocks that memlive does not know, and what finds
/// them.
fn not_known(app: &App, ripple: &Ripple) -> Option<String> {
    app.find_unknown_blocks(ripple.all_known).map(|keys| format!("some blocks of the heap{keys}"))
}

/// The ripples in the inspector: where they started, how far they are, and when the
/// memory was read.
pub(super) fn lines(app: &App, ripple: &Ripple) -> Vec<Line<'static>> {
    let from = Span::raw(format!("from {}", ripple.start.name)).bold();
    let mut lines = vec![Line::from(vec![Span::styled("ripples ", dim()), from])];
    let Some(spread) = ripple.spread() else {
        lines.push(kv("", following(ripple)));
        return lines;
    };
    match (spread.at_end(), spread.last()) {
        (_, 0) => lines.push(kv("end", nothing(ripple, spread))),
        (true, last) => {
            lines.push(kv("end", format!("after {}", counted(last.into(), "step"))));
            lines.push(kv("in all", blocks(spread.so_far())));
            lines.push(kv("", everything(ripple, spread)));
        }
        (false, _) => {
            lines.push(kv("step", step(ripple, spread)));
            lines.push(kv("in all", blocks(spread.so_far())));
        }
    }
    lines.extend(outside(app, spread).map(|text| kv("outside", text)));
    lines.extend(not_known(app, ripple).map(|text| kv("unknown", text)));
    let keys = ["unread"].into_iter().chain(std::iter::repeat(""));
    lines.extend(unread(app, ripple, spread).into_iter().zip(keys).map(|(text, key)| kv(key, text)));
    let at = app.timeline.rel(spread.found().at_ns);
    lines.extend(read_ago(app, ripple, spread).map(|ago| kv("read", format!("at +{at:.1}s, {ago}"))));
    lines
}

/// The same in one line, for the strip under a narrow map.
pub(super) fn parts(app: &App, ripple: &Ripple) -> Vec<Part> {
    let Some(spread) = ripple.spread() else { return vec![part(0, "", following(ripple))] };
    let mut parts = match (spread.at_end(), spread.last()) {
        (_, 0) => vec![part(0, "", nothing(ripple, spread))],
        (true, last) => vec![
            part(0, "end", format!("after {}", counted(last.into(), "step"))),
            part(0, "in all", blocks(spread.so_far())),
            // Without it, those reached would pass for all there are.
            match spread.found().more {
                true => part(0, "", "there are more"),
                false => part(2, "", everything(ripple, spread)),
            },
        ],
        (false, _) => vec![part(0, "step", step(ripple, spread)), part(1, "in all", blocks(spread.so_far()))],
    };
    // What was not read can lead to more as well. The inspector says why it was not.
    let unread = unread_bytes(spread);
    if unread > 0 {
        parts.push(part(0, "unread", format_size_short(unread)));
    }
    parts.extend(outside(app, spread).map(|text| part(1, "outside", text)));
    parts.extend(not_known(app, ripple).map(|text| part(3, "unknown", text)));
    parts.extend(read_ago(app, ripple, spread).map(|ago| part(4, "read", ago)));
    parts
}

/// What brightness says of a cell, in words: the step that reached it.
pub(super) fn reached(ripple: &Ripple, start: u64, end: u64) -> String {
    let spread = ripple.spread();
    match ripple.lit(start, end) {
        Some(0) => "where the ripples started".into(),
        Some(step) => format!("reached in step {step}"),
        None if spread.is_some_and(|spread| spread.comes_to(start, end)) => "not reached yet".into(),
        None if spread.is_none() => "not reached yet".into(),
        None => "not reached".into(),
    }
}

/// The keys of the ripples, with the one of the inspector where it needs one.
pub(super) fn hints(ripple: &Ripple, inspector: Option<Hint>) -> Vec<Hint> {
    let space = match ripple.spread() {
        Some(spread) if spread.at_end() => "again",
        Some(spread) if spread.is_held() => "go on",
        _ => "hold",
    };
    let mut hints = vec![
        (2, "space", space),
        (3, ", .", "one step"),
        (4, "Z", "fit all reached"),
        (5, "+ -", "zoom"),
        (6, "hjkl", "move"),
        (8, "c", "color"),
    ];
    if !ripple.has_steps() {
        hints.retain(|(_, keys, _)| !matches!(*keys, "space" | ", ."));
    }
    hints.extend(inspector.map(|(_, keys, what)| (7, keys, what)));
    hints.extend([(1, "O Esc", "end"), (9, "q", "quit")]);
    hints
}
