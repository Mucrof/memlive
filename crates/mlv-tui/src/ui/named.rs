//! What the panel says of the functions and variables under the cursor:
//!
//! ```text
//! is in   variable image_cache of kinds, 6 MiB
//! here    14 variables of kinds: part of image_cache, names 4 KiB, …
//! is in   data of kinds
//! ```
//!
//! The first where one of them has the whole cell, the second where there are several,
//! or one with a part of the cell. The third is for the memory between variables and
//! for files that have no names: the map calls much of it anonymous, as the kernel does.
//!
//! Beside the map, that takes two rows at most. On a terminal too narrow for the panel,
//! it is a part of the line that says where the cursor is.

use mlv_core::names::Thing;
use mlv_core::symbols::short_name;
use mlv_core::units::{counted, format_size};
use ratatui::text::{Line, Span};

use crate::app::App;
use crate::app::names::{Named, NamedThing};
use crate::ui::dim;
use crate::ui::fit::Part;
use crate::ui::inspector::kv;
use crate::ui::names::short;

/// The rows beside the map.
const ROWS: usize = 2;

/// The columns of a line in the panel that its key takes.
const KEY: usize = 8;

/// The key of the line where one of them, or the file's data, has the whole cell.
const IS_IN: &str = "is in";

/// Before the name of what reaches out of the cell. Its size could be taken for what
/// the cell has of it.
const PART: &str = "part of ";

/// How wide a name is at most, and that of its file.
const NAME: usize = 32;

/// How wide they are where several names stand beside each other: as wide as there is
/// room for. The panel tells all of the file's too, with the mapping.
const SEVERAL: [(usize, usize); 5] = [(NAME, 18), (24, 18), (18, 18), (15, 12), (12, 12)];

/// What the panel says of `[start, end)`, the cursor's cell or the byte under the hex
/// cursor, in rows of `width` columns: two at most, unless it is `whole`.
pub(super) fn lines(app: &App, start: u64, end: u64, width: usize, whole: bool) -> Vec<Line<'static>> {
    let Some(named) = app.named(start, end, whole) else { return Vec::new() };
    let rows = if whole { usize::MAX } else { ROWS };
    let mut lines = Vec::new();
    if let Some((key, text)) = said(&named, start, end, width.saturating_sub(KEY), rows) {
        let keys = [key].into_iter().chain(std::iter::repeat(""));
        lines.extend(keys.zip(text).map(|(key, row)| kv(key, row)));
    }
    if let [thing] = &named.largest[..]
        && whole
        && !thing.others.is_empty()
    {
        lines.push(kv("also", thing.others.join(", ")));
    }
    if let Some(why) = named.lacking.filter(|_| whole && (named.largest.is_empty() || !named.whole)) {
        lines.push(kv("names", why));
    }
    lines
}

/// The same as a part of the line that stands in for the panel, in `room` columns.
pub(super) fn part(app: &App, start: u64, end: u64, room: usize) -> Option<Part> {
    let named = app.named(start, end, false)?;
    let lead = if named.whole { "in " } else { "" };
    let (_, mut text) = said(&named, start, end, room.saturating_sub(lead.len()), 1)?;
    Some((1, vec![Span::styled(lead, dim()), Span::raw(text.swap_remove(0))]))
}

/// The key and the rows of what there is to say, if there is anything: `rows` of them at
/// most, of `room` columns.
fn said(named: &Named, start: u64, end: u64, room: usize, rows: usize) -> Option<(&'static str, Vec<String>)> {
    let key = if named.whole { IS_IN } else { "here" };
    let file = &named.file;
    let text = match &named.largest[..] {
        [] if named.in_data => vec![format!("data of {}", short(file, room.saturating_sub("data of ".len())))],
        [] => return None,
        [thing] if named.functions + named.variables <= 1 => one(thing, file, start, end, room, rows),
        _ => several(named, start, end, room, rows),
    };
    Some((key, text))
}

/// `named`, a part of the file called `file`: `variable image_cache of kinds, 6 MiB`.
/// The name comes in full where there are rows enough for it.
fn one(named: &NamedThing, file: &str, start: u64, end: u64, room: usize, rows: usize) -> Vec<String> {
    let NamedThing { thing, name, .. } = named;
    let part = if is_part(thing, start, end) { PART } else { "" };
    // C++ has data that says itself what it is, and is no variable: `vtable for Shape`.
    let kind = if name.contains(" for ") { part.to_string() } else { format!("{part}{} ", thing.kind.word()) };
    let offset = if end - start == 1 { format!("+{:#x}", start - thing.start) } else { String::new() };
    let size = format_size(thing.size);
    if rows == usize::MAX {
        return vec![format!("{kind}{name}{offset} of {file}, {}", in_one_row(&size))];
    }
    // In one row, both share it.
    let rest = if rows == 1 { room / 3 } else { room.saturating_sub("of , ".len() + size.len()) };
    let whose = format!("of {}, {size}", short(file, rest.min(NAME)));
    let room_for_name = if rows == 1 { room.saturating_sub(wide(&whose) + 1) } else { room };
    // The name of a part needs the room more than the word for what it is.
    let name = short_name(name);
    let is_tight = wide(&kind) + wide(name) + offset.len() > room_for_name;
    let lead = if is_tight && !part.is_empty() { part } else { &kind };
    let name = short(name, room_for_name.saturating_sub(lead.len() + offset.len()));
    filled(&[format!("{lead}{name}{offset}"), whose], room)
}

/// How many functions and variables there are, and as many of the largest as have room
/// in `rows` rows: `14 variables of kinds: part of image_cache, names 4 KiB, …`.
fn several(named: &Named, start: u64, end: u64, room: usize, rows: usize) -> Vec<String> {
    let (all, largest) = (named.functions + named.variables, &named.largest);
    // A stripped file does not name all of them.
    let mut counts = Vec::from_iter(named.lacking.as_ref().map(|_| "at least".to_string()));
    for (n, what) in [(named.functions, "function"), (named.variables, "variable")].into_iter().filter(|c| c.0 > 0) {
        counts.extend((what == "variable" && named.functions > 0).then(|| "and".to_string()));
        counts.push(counted(n as u64, what));
    }
    let text = |(widest, of_file): (usize, usize), (part, with_sizes): (&str, bool), n: usize| {
        let mut pieces = counts.clone();
        let file = short(&named.file, of_file);
        pieces.extend(["of".to_string(), format!("{file}{}", if n > 0 { ":" } else { "" })]);
        for (i, NamedThing { thing, name, .. }) in largest[..n].iter().enumerate() {
            let name = short(short_name(name), widest);
            let more = if i + 1 < n || n < all { "," } else { "" };
            let size = format_size(thing.size);
            pieces.push(match is_part(thing, start, end) {
                true => format!("{part}{name}{more}"),
                false if !with_sizes => format!("{name}{more}"),
                false if widest == usize::MAX => format!("{name} {}{more}", in_one_row(&size)),
                false => format!("{name} {size}{more}"),
            });
        }
        pieces.extend((0 < n && n < all).then(|| "…".to_string()));
        filled(&pieces, room)
    };
    if rows == usize::MAX {
        return text((usize::MAX, usize::MAX), (PART, true), largest.len());
    }
    let fits = |text: &Vec<String>| text.len() <= rows && text.iter().all(|row| wide(row) <= room);
    // A name says more than its size does, so it is cut last.
    let mut ways =
        SEVERAL.into_iter().flat_map(|widths| [(PART, true), ("", true), ("", false)].map(|with| (widths, with)));
    let most = |(widths, with)| (1..=largest.len()).map(|n| text(widths, with, n)).take_while(fits).last();
    ways.find_map(most).unwrap_or_else(|| text(SEVERAL[0], ("", false), 0).into_iter().take(rows).collect())
}

/// `size` with a space at which the panel does not break a row: it breaks names that
/// are longer than one.
fn in_one_row(size: &str) -> String {
    size.replace(' ', "\u{a0}")
}

/// `pieces` one after the other in rows of `width` columns. None is broken.
fn filled(pieces: &[String], width: usize) -> Vec<String> {
    let mut rows: Vec<String> = Vec::new();
    for piece in pieces {
        match rows.last_mut() {
            Some(row) if wide(row) + 1 + wide(piece) <= width => {
                row.push(' ');
                row.push_str(piece);
            }
            _ => rows.push(piece.clone()),
        }
    }
    rows
}

/// Whether `thing` and `[start, end)` each have bytes that the other has not.
fn is_part(thing: &Thing, start: u64, end: u64) -> bool {
    !thing.holds(start, end) && !thing.lies_in(start, end)
}

/// The columns that `text` takes.
fn wide(text: &str) -> usize {
    Span::raw(text).width()
}
