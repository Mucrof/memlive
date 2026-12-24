//! Drawing. Everything here reads the `App`. What it changes is what
//! drawing finds out, such as the grid's size and scroll position (through
//! `App::prepare_grid`), the rows each table shows, and that Help's
//! messages were read.
//!
//! This module draws the frame and the status line, and holds the helpers
//! several panels use. Each panel and tab has a module:
//!
//! - `header`: the two lines at the top.
//! - `tabline`: the tabs' titles under it.
//! - `hints`: the keys on the status line, when no message takes it.
//! - `map`, `hex` and `minimap`: the Map tab's grid, the hex view that can
//!   take its place, and the minimap under the inspector.
//! - `inspector` and `strip`: the panel beside the map, with the legend
//!   under it or beside it, and the lines under the map that stand in for
//!   both on a narrow terminal.
//! - `corefile`: what a core file's session has in place of the timeline, and of
//!   the mappings' and threads' tables.
//! - `mappings`, `threads`, `sites`, `heap`, `events` and `help`: the other
//!   tabs, with `findings` for the pointer scans and the biographies the
//!   Events tab shows, and `session` for what Help says of the session.
//! - `ramview`: the RAM of the computer.
//! - `show`: no panel, but the map and its figures as `memlive show` prints them.
//! - `fit` and `table`: what a line, and what a table, leaves out where it
//!   has no room for all of it.

use std::ops::Range;

use mlv_core::units::{addr_width, format_size_short};
use ratatui::Frame;
use ratatui::buffer::{Buffer, CellDiffOption};
use ratatui::crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph};

use crate::app::{App, BodyPlan, Offer, PromptKind, Tab};
use crate::history::Mode;
use crate::legend;
use crate::lists::List;
use crate::paint::Seen;
use crate::palette::to_color;
use crate::spots::Spot;
use crate::timeview;
use crate::ui::events::draw_events;
use crate::ui::header::draw_header;
use crate::ui::heap::draw_heap;
use crate::ui::help::draw_help;
use crate::ui::hex::draw_hex;
use crate::ui::inspector::{draw_inspector, draw_whole};
use crate::ui::map::{draw_grid, gutter_and_columns};
use crate::ui::mappings::draw_mappings;
use crate::ui::sites::draw_sites;
use crate::ui::strip::{draw_strip, strip_rows};
use crate::ui::tabline::draw_tabs;
use crate::ui::threads::draw_threads;

pub(crate) mod corefile;
mod events;
mod findings;
pub(crate) mod fit;
mod header;
mod heap;
pub(crate) mod help;
mod hex;
mod hints;
mod inspector;
pub(crate) mod keepers;
mod leaked;
mod map;
mod mappings;
mod minimap;
mod named;
pub(crate) mod names;
mod packed;
mod python;
pub(crate) mod ramview;
mod ripples;
mod session;
pub mod show;
mod sites;
mod strip;
mod table;
mod tabline;
mod threads;

pub use crate::squares::{GHOST, HIT};
pub(crate) use hex::hit_style;
pub(crate) use hints::note_keys;
pub use map::{START, flash_rgb, ghost_rgb};
pub(crate) use minimap::address_at;

/// Narrowest inspector; it also takes the columns the grid cannot use,
/// up to [`INSPECTOR_MAX_WIDTH`], which leaves room for long names in the
/// legend.
const INSPECTOR_WIDTH: u16 = 40;

/// A wide terminal's inspector can be wider, beside a map ([`WIDE_FROM`]).
const INSPECTOR_MAX_WIDTH: u16 = 64;

/// Below this width the inspector would squeeze the grid too much.
const MIN_WIDTH_FOR_INSPECTOR: u16 = 90;

/// From this width on, the panels beside the map take every column that it
/// leaves, and the legend gets a column of its own where there is room. A
/// map of 64 cells a row starts just below this width, and leaves the room
/// from 231 columns on. Starting lower, the legend would have its column
/// for a few widths beside a map of 32 cells, lose it, and get it back.
const WIDE_FROM: u16 = 190;

/// The narrowest inspector beside the legend's column.
const INSPECTOR_BESIDE_LEGEND: u16 = 48;

/// The legend's column: its notes are written for the narrowest inspector.
const LEGEND_MIN_WIDTH: u16 = INSPECTOR_WIDTH;

/// Here every label of memlive's own fits it, "shared with one other (fork,
/// copy-on-write)" among them.
const LEGEND_WIDTH: u16 = 49;

/// The program's names can be longer.
const LEGEND_MAX_WIDTH: u16 = INSPECTOR_MAX_WIDTH;

/// From this terminal height on, the timeline draws the live heap and the
/// rate of events under RSS; below it, RSS alone.
const TALL_TIMELINE_FROM: u16 = 40;

/// The cursor is bright red in every view. The kind, permission and page-state
/// palettes avoid saturated red so that it stands out; in the per-object
/// mode, whose hues come from hashes, the white brackets still tell it apart.
pub(crate) const CURSOR_RGB: (u8, u8, u8) = (255, 30, 30);

fn cursor_style(truecolor: bool) -> Style {
    Style::new().fg(Color::White).bg(to_color(CURSOR_RGB, truecolor)).bold()
}

pub(crate) fn dim() -> Style {
    Style::new().fg(Color::Indexed(244))
}

/// What is drawn to be there and not to be read: borders, and memory that is not.
pub(crate) const FAINT: Color = Color::Indexed(238);

pub(crate) fn faint() -> Style {
    Style::new().fg(FAINT)
}

pub fn draw(f: &mut Frame, app: &mut App) {
    draw_in(f, f.area(), app);
    scrub(f.buffer_mut());
}

/// Takes out of a frame what the terminal would act on instead of showing.
/// Ratatui drops control characters, but when it draws a line or a table it
/// keeps a character without width in the cell before it, and the
/// bidirectional-text controls have none: text from the program (its name, a
/// path, a function, a mark) could reorder what follows it on screen. Run on
/// each frame once it is drawn.
///
/// The sequence that has a terminal show an image stays: it is memlive's own,
/// and the cells of an image are marked, as no cell with a text is.
pub fn scrub(buf: &mut Buffer) {
    for cell in &mut buf.content {
        let text = cell.diff_option == CellDiffOption::None;
        if text && cell.symbol().chars().any(mlv_core::text::is_unsafe) {
            let kept: String = cell.symbol().chars().filter(|&c| !mlv_core::text::is_unsafe(c)).collect();
            cell.set_symbol(if kept.is_empty() { " " } else { &kept });
        }
    }
}

/// Draws `app` into `area` of the frame (all of it but the process bar,
/// when several processes are shown).
pub fn draw_in(f: &mut Frame, area: Rect, app: &mut App) {
    // What goes stale with time is found again as this frame draws it: what
    // lies around the body always, the body when it is drawn.
    app.forget_chrome();
    app.spots.get_mut().clear();
    // The session drawn is the one shown: a collector of heat starts once
    // its mode has been shown long enough, which the frames tell.
    app.sync_focus(true);
    // What the frame does with the map tab's body, as the loop planned it:
    // drawn unless planned otherwise.
    let plan = app.body_plan.replace(BodyPlan::Draw);
    if app.time_view.is_some() || app.ram_view.is_some() {
        app.forget_redraw();
        app.kept_body.borrow_mut().take();
        // The full-screen timeline, or the RAM of the computer, takes the place
        // of the tab and the panel.
        let [header, tabs, body, status] =
            Layout::vertical([Constraint::Length(2), Constraint::Length(1), Constraint::Min(3), Constraint::Length(1)])
                .areas(area);
        if app.ram_view.is_some() {
            app.draw_ram_view(f, body);
        } else {
            if let Some(view) = app.time_view.as_mut() {
                view.columns = body.width.saturating_sub(2 + timeview::GUTTER);
            }
            timeview::draw_full(f, body, app);
        }
        app.update_rates();
        draw_header(f, header, app);
        draw_tabs(f, tabs, app);
        draw_status(f, status, app);
        return;
    }
    // The timeline's three curves when there is room for them and a map.
    let timeline_rows = match &app.core {
        _ if area.height < TALL_TIMELINE_FROM => 4,
        Some(core) => corefile::panel_rows(app, core, area),
        None => 6,
    };
    let [header, tabs, body, timeline, status] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(timeline_rows),
        Constraint::Length(1),
    ])
    .areas(area);
    // The body goes first: drawing the grid re-fits the granularity, which
    // the header then reports.
    if app.tab != Tab::Map {
        app.kept_body.borrow_mut().take();
        app.forget_redraw();
    }
    match app.tab {
        Tab::Map => draw_map_tab(f, body, body.union(timeline), app, plan),
        Tab::Mappings if app.core.is_some() => corefile::draw_mappings(f, body, app),
        Tab::Threads if app.core.is_some() => corefile::draw_threads(f, body, app),
        Tab::Mappings => draw_mappings(f, body, app),
        Tab::Sites => draw_sites(f, body, app),
        Tab::Heap => draw_heap(f, body, app),
        Tab::Threads => draw_threads(f, body, app),
        Tab::Events => draw_events(f, body, app),
        Tab::Help => draw_help(f, body, app),
    }
    app.update_rates();
    draw_header(f, header, app);
    draw_tabs(f, tabs, app);
    if app.tab != Tab::Map || !app.inspector.open {
        match &app.core {
            Some(core) => corefile::draw_panel(f, timeline, app, core),
            None => timeview::draw_panel(f, timeline, app),
        }
    }
    draw_status(f, status, app);
}

/// Where the map tab draws what.
struct Panels {
    /// The map, or the hex view in its place.
    map: Rect,
    /// The inspector beside it.
    inspector: Option<Rect>,
    /// The legend beside that. Without a column of its own, it stands under
    /// the inspector.
    legend: Option<Rect>,
    /// The strip under the map, on a terminal too narrow for an inspector.
    /// The map's bottom border then holds the legend.
    strip: Option<Rect>,
}

impl Panels {
    fn of(app: &App, body: Rect) -> Panels {
        if body.width < MIN_WIDTH_FOR_INSPECTOR {
            let rows = strip_rows(body.height);
            let [map, strip] = Layout::vertical([Constraint::Min(0), Constraint::Length(rows)]).areas(body);
            return Panels { map, inspector: None, legend: None, strip: Some(strip) };
        }
        let rest = body.width.saturating_sub(map_width(app, body.width));
        let wide = body.width >= WIDE_FROM;
        let own_column = wide && rest >= INSPECTOR_BESIDE_LEGEND + LEGEND_MIN_WIDTH;
        let legend = if own_column {
            let spare = rest.saturating_sub(INSPECTOR_MAX_WIDTH);
            spare.clamp(LEGEND_WIDTH, LEGEND_MAX_WIDTH).min(rest - INSPECTOR_BESIDE_LEGEND)
        } else {
            0
        };
        // The line under the hex view's bytes has a use for more columns
        // than the bytes take; a map has none.
        let most = if wide && app.hex.is_none() { u16::MAX } else { INSPECTOR_MAX_WIDTH };
        let side = (rest - legend).clamp(INSPECTOR_WIDTH, most);
        let widths = [Constraint::Min(20), Constraint::Length(side), Constraint::Length(legend)];
        let [map, side, legend] = Layout::horizontal(widths).areas(body);
        Panels { map, inspector: Some(side), legend: own_column.then_some(legend), strip: None }
    }
}

/// The map tab: the map, or the hex view in its place, and the inspector
/// beside it or the strip under it, or the whole inspector over `all`, which
/// the timeline is part of. The map is copied from the frame that kept it
/// when the loop planned so and the room for it is the same; the rest is
/// drawn anew, with what that map showed. The whole inspector needs that
/// too: the map is drawn, and then covered.
fn draw_map_tab(f: &mut Frame, body: Rect, all: Rect, app: &mut App, plan: BodyPlan) {
    let Panels { map, inspector, legend: legend_area, strip } = Panels::of(app, body);
    let kept = app.kept_body.take().filter(|(kept, _)| plan == BodyPlan::Reuse && kept.area == map);
    let (kept, seen) = match kept {
        // A map reused still goes stale when it said it would.
        Some((kept, seen)) => {
            paste(f.buffer_mut(), &kept);
            (Some(kept), seen)
        }
        None => {
            app.forget_redraw();
            let seen = draw_map_body(f, map, app);
            // Kept for frames that change nothing in it; any other frame
            // that draws it leaves none kept, so that none older is used.
            ((plan != BodyPlan::Draw).then(|| copy_area(f.buffer_mut(), map)), seen)
        }
    };
    hex::note_bytes(app, map);
    if app.inspector.open {
        draw_whole(f, all, app, &seen);
        // What it covers takes no clicks.
        app.grid_hits = None;
        app.note(all, Spot::Cover);
    } else if let Some(side) = inspector {
        draw_inspector(f, side, legend_area, app, &seen);
    } else if let Some(strip) = strip {
        // The legend on the map's bottom border, where the map has one.
        let width = map.width.saturating_sub(2);
        if map.height > 2 {
            let line = legend::line(app, &seen, width as usize, app.now());
            f.buffer_mut().set_line(map.x + 1, map.bottom() - 1, &line, width);
            let title = line.spans.first().map_or(0, Span::width) as u16;
            let title = Rect { x: map.x + 1, y: map.bottom() - 1, width: title.min(width), height: 1 };
            app.note(title, Spot::Key(KeyCode::Char('c')));
        }
        draw_strip(f, strip, app, &seen);
    }
    *app.kept_body.borrow_mut() = kept.map(|kept| (kept, seen));
}

/// The cells of `area` of `buf`, copied a row at a time.
fn copy_area(buf: &Buffer, area: Rect) -> Buffer {
    let mut kept = Buffer::empty(area);
    if !area.is_empty() {
        let width = area.width as usize;
        for y in area.top()..area.bottom() {
            let (from, to) = (buf.index_of(area.x, y), kept.index_of(area.x, y));
            kept.content[to..to + width].clone_from_slice(&buf.content[from..from + width]);
        }
    }
    kept
}

/// Puts the cells `kept` holds back where they were copied from.
fn paste(buf: &mut Buffer, kept: &Buffer) {
    let area = kept.area;
    if area.is_empty() {
        return;
    }
    let width = area.width as usize;
    for y in area.top()..area.bottom() {
        let (from, to) = (kept.index_of(area.x, y), buf.index_of(area.x, y));
        buf.content[to..to + width].clone_from_slice(&kept.content[from..from + width]);
    }
}

/// What the map draws, for the legend.
fn draw_map_body(f: &mut Frame, area: Rect, app: &mut App) -> Seen {
    if app.hex.is_some() { draw_hex(f, area, app) } else { draw_grid(f, area, app) }
}

/// The columns the map uses of a tab `body_width` columns wide, with room
/// left for the narrowest inspector. The grid uses a power of two of columns,
/// so it rarely fills its area exactly, and the panels beside it take what is
/// left over. The hex view's lines have a width of their own,
/// closed up where the inspector would otherwise cover their text.
fn map_width(app: &App, body_width: u16) -> u16 {
    if app.hex.is_some() {
        let roomy = body_width >= hex::ROOMY_WIDTH + INSPECTOR_WIDTH;
        return if roomy { hex::ROOMY_WIDTH } else { hex::CLOSE_WIDTH };
    }
    const BORDERS: u16 = 2;
    let (gutter, columns) = gutter_and_columns(app, body_width.saturating_sub(INSPECTOR_WIDTH + BORDERS));
    BORDERS + gutter + columns
}

pub(crate) fn put(buf: &mut Buffer, x: u16, y: u16, symbol: &str, style: Style) {
    if let Some(cell) = buf.cell_mut((x, y)) {
        cell.set_symbol(symbol).set_style(style);
    }
}

pub(crate) fn thread_label(app: &App, tid: u32) -> String {
    match app.view().threads().get(&tid) {
        Some(t) if !t.name.is_empty() => format!("{tid} {}", t.name),
        _ => tid.to_string(),
    }
}

/// The name of a mapping, or on a narrow terminal, of a file, the name
/// without its directories: that end of a path tells the files apart.
fn mapping_name(v: &mlv_core::Vma, narrow: bool) -> &str {
    let name = v.display_name();
    if narrow { name.rsplit('/').next().unwrap_or(name) } else { name }
}

/// `text` cut to `width` characters, with an ellipsis if it was longer.
pub(crate) fn clip(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// The upper half of the address space is the kernel's. A process has its
/// `[vsyscall]` page mapped there, on x86-64, and nothing else.
const KERNEL_HALF: u64 = 1 << 63;

/// The digits that show every address in the program's half of the address
/// space whole, and those that show every mapped one whole.
fn address_digits(view: &mlv_core::Model) -> (usize, usize) {
    let last = |v: &mlv_core::Vma| v.end - 1;
    let digits = |last: Option<u64>| addr_width(last.unwrap_or(0));
    (digits(view.vmas().rev().find(|v| v.start < KERNEL_HALF).map(last)), digits(view.vmas().next_back().map(last)))
}

/// `addr` in `digits` hex digits: one that takes more keeps its last ones,
/// after an ellipsis, as `…fffff600000` for the `[vsyscall]` page.
pub(crate) fn addr_text(addr: u64, digits: usize) -> String {
    let text = format!("{addr:0digits$x}");
    let more = text.len().saturating_sub(digits);
    if more == 0 { text } else { format!("…{}", &text[more + 1..]) }
}

/// The border of a tab, or of a part of one, `width` columns wide. On a
/// narrow terminal, its title loses the parts that do not fit, and on any
/// where the border would cut a number short.
fn table_block(title: String, width: u16) -> Block<'static> {
    let title = fit::first_parts(&title, width.saturating_sub(2) as usize).to_string();
    Block::bordered().title(title).border_style(faint())
}

/// 1234567 as "1.2M", for rates.
pub(crate) fn format_count(v: f64) -> String {
    match v {
        v if v >= 1e9 => format!("{:.1}G", v / 1e9),
        v if v >= 1e6 => format!("{:.1}M", v / 1e6),
        v if v >= 1e3 => format!("{:.1}k", v / 1e3),
        v => format!("{v:.0}"),
    }
}

/// The `lines` of a tab without columns. One that is too long is cut, with an
/// ellipsis where that is inside a number.
fn draw_lines(f: &mut Frame, area: Rect, title: String, lines: Vec<Line<'static>>) {
    let room = area.width.saturating_sub(2) as usize;
    let lines: Vec<Line> = lines.into_iter().map(|line| fit::numbers_whole(line, room)).collect();
    f.render_widget(Paragraph::new(lines).block(table_block(title, area.width)), area);
}

/// `text` in place of the rows of a list in `area`, inside its border, on as
/// many rows as it takes.
pub(crate) fn message(area: Rect, text: &str) -> Vec<Line<'static>> {
    fit::indented(vec![Line::styled(format!(" {text}"), dim())], area.width.saturating_sub(2))
}

/// Notes the `rows` of `list` drawn in `area`, as many as it has room for.
fn note_rows(app: &App, area: Rect, list: List, rows: Range<usize>) {
    for (y, row) in (area.top()..area.bottom()).zip(rows) {
        app.note(Rect { y, height: 1, ..area }, Spot::Row(list, row));
    }
}

/// `n` in full where that takes at most `digits` columns, else as
/// [`format_count`] writes it: cut to them, it would read as another number.
fn count_text(n: u64, digits: usize) -> String {
    let text = n.to_string();
    if text.len() <= digits { text } else { format_count(n as f64) }
}

fn signed_size(v: i64) -> String {
    if v >= 0 {
        format!("+{}", format_size_short(v as u64))
    } else {
        format!("-{}", format_size_short(v.unsigned_abs()))
    }
}

/// The time from `from` to `to`, as a clock shows it: while `to` moves with
/// the present (`moving`), in whole seconds, and the screen is drawn again
/// as the next one begins; otherwise in tenths.
pub(crate) fn clock(app: &App, from: u64, to: u64, moving: bool) -> String {
    const S: u64 = 1_000_000_000;
    let ns = to.saturating_sub(from);
    if moving {
        app.chrome_by_ns(from.saturating_add((ns / S + 1) * S));
        format!("{}s", ns / S)
    } else {
        format!("{:.1}s", ns as f64 / 1e9)
    }
}

/// What follows [`time_state`] once the program has ended by the moment shown:
/// how it did, as in "■ ENDED +4.7s" and ": killed by SIGSEGV (11)".
pub(crate) fn how_it_ended(app: &App) -> String {
    let Some((t, info)) = app.end_shown() else { return String::new() };
    let how = if info.known() || info.oom_killed {
        format!(": {}", app.describe_end(&info))
    } else {
        " (memlive does not know how)".to_string()
    };
    // The state gives the time of the end, but where another process goes on
    // after it.
    let told = if app.replay { app.playhead() == t } else { app.following() || !app.is_live() };
    if told { how } else { format!(", ended +{:.1}s{how}", app.timeline.rel(t)) }
}

/// Where the view stands in time: "● LIVE +12s", "❚❚ PAST −3.2s behind live",
/// "■ ENDED +4.7s".
pub(crate) fn time_state(app: &App) -> String {
    let playhead = app.playhead();
    let at = app.timeline.rel(playhead);
    let moving = app.time_moves();
    // Held (`T`): nothing that counts on while the clock runs.
    if app.timeline_held() && app.is_live() {
        let what = if matches!(app.mode, Mode::Frozen(_)) { "PAUSED" } else { "PAST" };
        let icon = if matches!(app.mode, Mode::History { playing: true, .. }) { "▶" } else { "❚❚" };
        return format!("{icon} {what} +{at:.1}s, timeline held (T)");
    }
    // How far the view is behind the present. The present keeps moving while
    // the view is paused, so this keeps growing, as it should.
    let behind = || {
        let time = clock(app, playhead, app.shared_present(), moving);
        if app.is_live() { format!("−{time} behind live") } else { format!("{time} before the end") }
    };
    let ended = app.end_shown().map(|(t, _)| format!("ENDED +{:.1}s", app.timeline.rel(t)));
    match (&app.mode, ended) {
        (Mode::History { playing, speed }, ended) => {
            let icon = if *playing { "▶" } else { "❚❚" };
            let speed = if *playing { format!(" ×{speed}") } else { String::new() };
            match ended {
                _ if app.replay => format!("{icon} REPLAY{speed} +{at:.1}s"),
                Some(ended) if !app.is_live() => format!("{icon} {ended}"),
                _ => format!("{icon} PAST{speed} {}", behind()),
            }
        }
        (Mode::Frozen(_), Some(ended)) if !app.is_live() => format!("❚❚ {ended}"),
        (Mode::Frozen(_), _) => format!("❚❚ PAUSED {}", behind()),
        (Mode::Live, Some(ended)) => format!("■ {ended}"),
        (Mode::Live, None) if app.stream_ended => format!("■ NO MORE DATA +{at:.1}s"),
        (Mode::Live, None) => {
            format!("● LIVE +{}", clock(app, app.timeline.first().unwrap_or(playhead), playhead, moving))
        }
    }
}

/// The most rows a message takes, the status line's among them.
const MESSAGE_ROWS: usize = 6;

fn draw_status(f: &mut Frame, area: Rect, app: &App) {
    if area.is_empty() {
        return;
    }
    let width = area.width as usize;
    match app.prompt.as_ref().map(|prompt| &prompt.kind) {
        Some(PromptKind::Copy(offers)) => return draw_offers(f, area, app, offers),
        Some(PromptKind::Again(name)) => return draw_again(f, area, app, name),
        _ => {}
    }
    let line = if let Some(p) = &app.prompt {
        // A narrow terminal keeps its columns for what is typed.
        let narrow = area.width < MIN_WIDTH_FOR_INSPECTOR;
        let mut label = match &p.kind {
            PromptKind::Goto if narrow => "go to (address or name): ".into(),
            PromptKind::Goto => "go to (hex address, mapping, function or variable): ".into(),
            PromptKind::Granularity if narrow => "bytes per cell: ".into(),
            PromptKind::Granularity => "bytes per cell (a power of two, from 1 to 64G): ".into(),
            PromptKind::Search if narrow => "search (name, size, tid N, \"text\", x:ff, =42): ".into(),
            PromptKind::Search => "search (name; size 1K-4K, >1M; tid N; contents \"text\", x:de ad, =42): ".into(),
            PromptKind::EventFilter => "show only events: ".into(),
            PromptKind::Help => "search the help: ".into(),
            PromptKind::Save if narrow => "save as: ".into(),
            PromptKind::Save => format!("save {} as (Esc: cancel): ", app.what_is_saved()),
            PromptKind::Screen(taken) => taken.question(width),
            PromptKind::Copy(_) | PromptKind::Again(_) => String::new(),
        };
        // Where its examples leave too little, a label goes without them.
        const TYPED: usize = 20;
        if let Some((what, _)) = label.split_once(" (").filter(|_| narrow && label.chars().count() + TYPED > width) {
            label = format!("{what}: ");
        }
        // Typing longer than the room left shows its end.
        let room = width.saturating_sub(label.chars().count() + 1);
        let typed = p.input.chars().count();
        let shown: String = match typed > room {
            true => std::iter::once('…').chain(p.input.chars().skip(typed + 1 - room.max(1))).collect(),
            false => p.input.clone(),
        };
        Line::from(vec![Span::styled(label, Style::new().fg(Color::Yellow)), Span::raw(shown), "█".into()])
    } else if let Some(s) = app.status() {
        let area = draw_message(f, area, s);
        app.note(area, Spot::Message);
        return;
    } else {
        return hints::draw(f, area, app);
    };
    f.render_widget(Paragraph::new(line), area);
}

/// Draws a message on the last line, `area`. One that is longer takes rows of the
/// timeline above, for the seconds it stays. Returns the rows that it takes.
pub(crate) fn draw_message(f: &mut Frame, area: Rect, text: &str) -> Rect {
    if area.is_empty() {
        return area;
    }
    let width = area.width as usize;
    let style = Style::new().fg(Color::Yellow);
    let mut rows = fit::wrapped(Line::styled(format!(" {text}"), style), width);
    let most = MESSAGE_ROWS.min(area.y as usize + 1);
    if rows.len() > most {
        rows.truncate(most);
        rows[most - 1] = Line::styled(clip(&format!("{} …", rows[most - 1]), width), style);
    }
    let more = rows.len() as u16 - 1;
    let area = Rect { y: area.y - more, height: area.height + more, ..area };
    f.render_widget(Clear, area);
    f.render_widget(Paragraph::new(rows), area);
    area
}

/// The question of `Ctrl+R` while the program `name` runs, or once it has ended after
/// that was asked, with the keys that answer it, as a click there does.
fn draw_again(f: &mut Frame, area: Rect, app: &App, name: &str) {
    let asks = match app.offers_again {
        true => "has ended. Start it again?",
        false => "is still running. End it and start it again?",
    };
    let rest = asks.len() + "    y yes  n no".len();
    let name = clip(name, (area.width as usize).saturating_sub(rest).max(8));
    let question = format!(" {name} {asks}");
    let mut line = Line::from(question.fg(Color::Yellow));
    for (key, what) in [('y', " yes"), ('n', " no")] {
        line.push_span("  ");
        let from = line.width() as u16;
        line.push_span(Span::styled(key.to_string(), Style::new().fg(Color::White).bold()));
        line.push_span(Span::styled(what, dim()));
        let place = Rect { x: area.x + from, width: line.width() as u16 - from, ..area };
        app.note(place.intersection(area), Spot::Answer(KeyCode::Char(key)));
    }
    f.render_widget(Paragraph::new(line), area);
}

/// The question of `y`: what there is to copy, each with the key that takes it,
/// as a click there does. Without the room for all of it, the keys alone.
fn draw_offers(f: &mut Frame, area: Rect, app: &App, offers: &[Offer]) {
    let line = |words: bool| {
        let (mut line, mut places) = (Line::from(" copy".fg(Color::Yellow)), Vec::new());
        for offer in offers {
            line.push_span("  ");
            let from = line.width() as u16;
            line.push_span(Span::styled(offer.key.to_string(), Style::new().fg(Color::White).bold()));
            if words {
                line.push_span(Span::styled(format!(" {}", offer.what), dim()));
            }
            let place = Rect { x: area.x + from, width: line.width() as u16 - from, ..area };
            places.push((place.intersection(area), Spot::Answer(KeyCode::Char(offer.key))));
        }
        (line, places)
    };
    let (mut line, places) =
        Some(line(true)).filter(|(line, _)| line.width() <= area.width.into()).unwrap_or_else(|| line(false));
    let esc = "  Esc cancel";
    if line.width() + esc.len() <= area.width.into() {
        line.push_span(Span::styled(esc, dim()));
    }
    places.into_iter().for_each(|(place, answer)| app.note(place, answer));
    f.render_widget(Paragraph::new(line), area);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_with_too_many_digits_keeps_its_last_ones() {
        assert_eq!(addr_text(0x5555_5555_4000, 12), "555555554000");
        assert_eq!(addr_text(0x1000, 12), "000000001000");
        assert_eq!(addr_text(0xffff_ffff_ff60_0000, 16), "ffffffffff600000");
        assert_eq!(addr_text(0xffff_ffff_ff60_0000, 12), "…fffff600000");
    }

    #[test]
    fn a_count_too_long_for_its_column_is_rounded() {
        assert_eq!(count_text(99_999_999, 8), "99999999");
        assert_eq!(count_text(100_000_000, 8), "100.0M");
        assert_eq!(count_text(123_456_789_012, 8), "123.5G");
    }
}
