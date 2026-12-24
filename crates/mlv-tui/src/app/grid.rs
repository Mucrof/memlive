//! The map: where it looks and at what scale (the cursor, zoom and
//! granularity, the rows on screen), selections, jumps and search, and
//! what it singles out (the picked block, solo and the diff's baseline).

use std::rc::Rc;

use mlv_core::Vma;
use mlv_core::layout::{Curve, Fold, Geometry, Layout, Line, MAX_BYTES_PER_CELL, MIN_BYTES_PER_CELL, Span};
use mlv_core::search::Pattern;
use mlv_core::site::is_in_agent;
use mlv_core::symbols::MappedFile;
use mlv_core::units::{format_size, parse_addr, parse_size};
use mlv_core::vma::file_path;

use crate::app::trail::Jump;
use crate::app::{App, Query, Search, Tab};
use crate::heapview::{self, Baseline, CellBlock, CountBy, Holder, Holders, Solo};
use crate::history::Mode;
use crate::palette::ColorMode;
use crate::squares::SquareSize;
use crate::steady::{SMALLER_NS, Steady};

/// Zoom steps multiply or divide the granularity by this factor.
pub const ZOOM_FACTOR: u64 = 4;

/// The granularities `+` and `-` stop at on their way, finest last, with
/// the name the header gives each: a huge page, a page, and the 16 bytes
/// that glibc's malloc aligns blocks to, where a cell holds bytes of at
/// most one of glibc's blocks.
pub const ZOOM_STOPS: [(u64, &str); 3] = [(2 << 20, "huge page"), (4096, "page"), (16, "malloc alignment")];

/// The finest granularity `+` reaches: malloc's granule. `=` goes finer,
/// down to [`MIN_BYTES_PER_CELL`].
pub const FINEST_ZOOM: u64 = 16;

/// The finest granularity of the "everything on one screen" overview. Below
/// a page, a small program would fill the screen with its bytes, which is no
/// overview; `Z` and `=` have no such floor.
pub const FIT_MIN_BYTES_PER_CELL: u64 = 4096;

/// The name of a granularity that is one of [`ZOOM_STOPS`].
pub fn stop_name(bytes_per_cell: u64) -> Option<&'static str> {
    ZOOM_STOPS.iter().find(|s| s.0 == bytes_per_cell).map(|s| s.1)
}

/// The granularity a press of `+` goes to from `b`: a quarter of it, or the
/// stop between the two.
pub fn zoomed_in(b: u64) -> u64 {
    let next = (b / ZOOM_FACTOR).max(MIN_BYTES_PER_CELL);
    ZOOM_STOPS.iter().map(|s| s.0).find(|&s| next < s && s < b).unwrap_or(next)
}

/// The granularity a press of `-` goes to from `b`: four times it, or the
/// stop between the two.
pub fn zoomed_out(b: u64) -> u64 {
    let next = b.saturating_mul(ZOOM_FACTOR).min(MAX_BYTES_PER_CELL);
    ZOOM_STOPS.iter().rev().map(|s| s.0).find(|&s| b < s && s < next).unwrap_or(next)
}

/// Where zooming in puts the cursor inside the cell it zooms into (`z`
/// goes through them). An address the cursor was sent to (`g`, a jump)
/// wins in each, as long as the cursor stays on its cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Landing {
    /// On the cell's first data ([`App::first_data`]): a live block in the
    /// allocator's memory, mapped memory elsewhere.
    #[default]
    Data,
    /// On the cell's first mapped byte, whatever the mapping holds.
    Mapped,
    /// On the cursor's address: the cell's start, whatever it holds.
    Address,
}

impl Landing {
    /// The way after this one, in the order `z` goes through them.
    pub fn next(self) -> Landing {
        match self {
            Landing::Data => Landing::Mapped,
            Landing::Mapped => Landing::Address,
            Landing::Address => Landing::Data,
        }
    }

    /// What the header says of this way: nothing for the default.
    pub fn note(self) -> Option<&'static str> {
        match self {
            Landing::Data => None,
            Landing::Mapped => Some("zoom in: first mapped"),
            Landing::Address => Some("zoom in: same address"),
        }
    }

    /// What zooming in does this way, for the status line.
    fn describe(self) -> &'static str {
        match self {
            Landing::Data => {
                "when you zoom in, the cursor goes to the first data in the cell: a live block in the heap, mapped \
                 memory elsewhere"
            }
            Landing::Mapped => "when you zoom in, the cursor goes to the first mapped byte in the cell",
            Landing::Address => "when you zoom in, the cursor stays at its address",
        }
    }
}

/// What zooming in found first in the cell, for the status line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LandedOn {
    /// The first byte of a mapping.
    Mapped,
    /// A live block in the allocator's memory.
    Block,
    /// A block that solo mode keeps.
    Soloed,
    /// A block that the ripples reached, or where they started.
    Lit,
    /// Memory in RAM, in the view that shows no other (`U`).
    InRam,
}

impl LandedOn {
    fn phrase(self) -> &'static str {
        match self {
            LandedOn::Mapped => "mapped memory",
            LandedOn::Block => "live block",
            LandedOn::Soloed => "soloed block",
            LandedOn::Lit => "lit block",
            LandedOn::InRam => "memory in RAM",
        }
    }
}

/// Tile side of the Hilbert layout: 8 × 8 cells per tile.
pub const HILBERT_SIDE: u64 = 8;

/// The range of `v`, and what it folds as on the map. A mapping without
/// access holds nothing the program can use, and the agent's memory is
/// memlive's. Drawn at their size, a reservation of 64 MiB takes 256 rows at
/// 4 KiB a cell, and the agent's rings six times as many, between the parts
/// of the program's own memory.
fn span_of(v: &Vma) -> Span {
    let fold = if v.is_the_agents() {
        Some(Fold::Agent)
    } else if v.perms.is_none() {
        Some(Fold::Reserved)
    } else {
        None
    };
    Span { start: v.start, end: v.end, fold }
}

/// The map's layout and the overview's granularity, kept from one frame to
/// the next. Finding the overview's granularity builds a layout at each
/// power of two until one fits, and each build goes through every mapping:
/// with thousands of mappings that is milliseconds a frame. Both are made
/// again only when what they come from changes: the mappings' ranges and
/// what they fold as, the granularity, the space on screen, the arrangement
/// or the scale.
#[derive(Debug, Default)]
pub(super) struct LayoutMemo {
    /// The ranges of the mappings, in address order, that both were made
    /// from.
    spans: Vec<Span>,
    /// The overview's granularity, with the space and arrangement it fits.
    fit: Option<(FitKey, u64)>,
    /// The one drawn, which does not follow what is mapped for a moment only.
    pub(super) drawn: Steady<FitKey>,
    /// The layout last built, with its geometry and whether it folds.
    layout: Option<(Geometry, bool, Rc<Layout>)>,
}

/// What the overview's granularity depends on besides the mappings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FitKey {
    /// The arrangement, at the overview's finest granularity.
    pub template: Geometry,
    pub term_rows: u64,
    pub size: SquareSize,
    pub fold: bool,
}

/// The moment that a frame showed.
#[derive(Clone, Copy, Debug)]
struct Shown {
    at: u64,
    /// Whether time passed without a key.
    passes: bool,
    /// When the program that ran then was executed.
    executed: Option<u64>,
}

impl LayoutMemo {
    /// Forgets what was made from mappings other than `view`'s.
    fn sync(&mut self, view: &mlv_core::Model) {
        if !view.vmas().map(span_of).eq(self.spans.iter().copied()) {
            self.spans.clear();
            self.spans.extend(view.vmas().map(span_of));
            self.fit = None;
            self.layout = None;
        }
    }
}

/// The file name of a path, for messages.
fn short_path(path: &str) -> &str {
    path.rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or(path)
}

/// How well the name of a mapping fits what `g` looks for, the best first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum NameFit {
    /// The name of its file is the text, or its own name, with or without the
    /// brackets (`heap` for `[heap]`).
    Whole,
    /// The name of its file, or its own name, contains the text.
    PartOfFile,
    /// The rest of its name does: a directory, or ` (deleted)`.
    Elsewhere,
    /// The file is memlive's agent, which is not the program's.
    Agent,
}

/// How well the name of `vma` fits `needle`, a text in lowercase.
fn name_fit(vma: &Vma, needle: &str) -> Option<NameFit> {
    let name = vma.name.as_deref()?.to_lowercase();
    if !name.contains(needle) {
        return None;
    }
    let (path, file) = (file_path(&name), short_path(file_path(&name)));
    Some(match file.contains(needle) {
        _ if is_in_agent(path) => NameFit::Agent,
        _ if [path, file, file.trim_matches(['[', ']'])].contains(&needle) => NameFit::Whole,
        true => NameFit::PartOfFile,
        false => NameFit::Elsewhere,
    })
}

/// State of the memory grid.
#[derive(Clone, Debug)]
pub struct GridState {
    pub bytes_per_cell: u64,
    /// When set, the granularity follows the "everything on one screen"
    /// overview, re-fitted as mappings change or the terminal is resized.
    /// Any manual zoom turns it off.
    pub fit: bool,
    /// Cell-aligned address under the cursor; `None` until data arrives.
    pub cursor: Option<u64>,
    /// The map is printed rather than looked at in the interface: it has no cursor,
    /// and as many rows as it takes.
    pub printed: bool,
    /// Where memlive put the cursor itself, on the first mapping. While the
    /// cursor is there, the user has not moved it.
    placed: Option<u64>,
    /// The exact address the cursor was sent to (`g`, Enter in a list):
    /// while the cursor is on its cell, zooming in goes towards it rather
    /// than to the cell's start.
    pub aim: Option<u64>,
    /// First layout line shown.
    pub top_line: u64,
    /// The address the first line shown starts at (`Layout::line_start`).
    /// The view holds its place by this address: `top_line` is found from it
    /// in each new layout, so mappings that appear or go away above the
    /// screen do not move what is shown.
    pub top_addr: Option<u64>,
    /// Granularities to return to with Backspace.
    pub history: Vec<u64>,
    /// Whether the map shows only the memory in RAM, without the stretches between
    /// (`U`).
    pub packed: bool,
    /// Where the other of the two views looks: with the stretches, or without.
    pub(super) other: Place,
    /// The cursor's address as `U` was pressed, in the other view, and where it went in
    /// this one: as long as it stays there, `U` takes it back.
    pub(super) came_from: Option<(u64, u64)>,
    /// The moment that the last frame showed.
    last_shown: Option<Shown>,
    /// The column that moves up and down keep to in lines that have no cell there, and
    /// the address the last one took the cursor to.
    pub(super) lane: Option<(u64, u64)>,
    /// Where zooming in puts the cursor inside its cell (`z`).
    pub landing: Landing,
    /// Cells per screen line, set by the renderer from the space available.
    pub columns: u64,
    /// Terminal rows available to the grid, set by the renderer.
    pub term_rows: u64,
    /// Layout lines that fit on screen from `top_line` (twice the terminal
    /// rows in dense mode, less one for each fold; fewer than them where the
    /// squares are large).
    pub rows_visible: u64,
    /// Arrange cells along a Hilbert curve instead of left to right.
    pub hilbert: bool,
    /// How large the user wants the squares (`*`, `_`, `D`). They are drawn as
    /// large as there is room for ([`GridState::squares`]).
    pub size: SquareSize,
    /// The size that `D` goes back to.
    before_dense: SquareSize,
    /// The columns and rows of the screen that there are for squares, set by the
    /// renderer.
    pub room: Option<(u16, u16)>,
    /// The columns of the screen that a row of cells takes on the map, and in the view of
    /// the memory in RAM. The renderer sets both, so that keys that come right after `U`
    /// find the other view as it will be drawn.
    pub widths: [u16; 2],
    /// The size of the squares that the overview fills the screen with, the normal
    /// one or the dense one. Drawn larger, it is the same overview, of which a part
    /// is on the screen: two rows of large squares would hold no address space.
    fit_for: SquareSize,
    /// Draw a dark contour where one mapping ends and the next begins.
    pub borders: bool,
    /// Shade cells darker the less of them is in RAM (`o`).
    pub shading: bool,
    /// Draw each cell as a bar as high as its mapped share, or in the
    /// allocator's memory its share in live blocks (`f`).
    pub bars: bool,
    /// What folds drawn at its size instead (`u`): unmapped stretches, those
    /// without access and memlive's own.
    pub true_scale: bool,
    /// Cells changed in the last second drawn brighter, and the outline of
    /// freed memory where nothing lives now (`F`). Off by default: a channel of
    /// its own over the confirmed colors.
    pub flashes: bool,
}

/// Where a view of the map looks, and at what scale: kept while the other one shows.
#[derive(Clone, Debug)]
pub(super) struct Place {
    pub bytes_per_cell: u64,
    pub fit: bool,
    pub top_addr: Option<u64>,
    pub history: Vec<u64>,
}

impl Default for Place {
    fn default() -> Self {
        Place { bytes_per_cell: FIT_MIN_BYTES_PER_CELL, fit: true, top_addr: None, history: Vec::new() }
    }
}

impl Default for GridState {
    fn default() -> Self {
        GridState {
            bytes_per_cell: 16 * 1024,
            fit: true,
            cursor: None,
            printed: false,
            placed: None,
            aim: None,
            top_line: 0,
            top_addr: None,
            history: Vec::new(),
            packed: false,
            other: Place::default(),
            came_from: None,
            last_shown: None,
            lane: None,
            landing: Landing::Data,
            columns: 64,
            term_rows: 20,
            rows_visible: 20,
            hilbert: false,
            size: SquareSize::Normal,
            before_dense: SquareSize::Normal,
            room: None,
            widths: [128; 2],
            fit_for: SquareSize::Normal,
            borders: true,
            shading: true,
            bars: true,
            true_scale: false,
            flashes: false,
        }
    }
}

impl GridState {
    /// How large the squares are drawn: as large as the user wants them, or as
    /// there is room for.
    pub fn squares(&self) -> SquareSize {
        self.with_room(self.size)
    }

    fn with_room(&self, size: SquareSize) -> SquareSize {
        self.room.map_or(size, |(columns, rows)| size.at_most(columns, if self.printed { u16::MAX } else { rows }))
    }

    /// Whether the overview is on the screen, and all of it.
    pub fn shows_all(&self) -> bool {
        self.fit && self.squares() <= self.fit_for
    }

    /// Whether the cursor is where memlive put it itself, as far as is seen here.
    pub(super) fn is_where_it_was_put(&self) -> bool {
        self.cursor == self.placed
    }

    /// Has the cursor put at the start of the memory again.
    pub(super) fn forget_cursor(&mut self) {
        (self.cursor, self.placed, self.aim) = (None, None, None);
    }

    /// The same view for the next run of the program, whose memory is at other
    /// addresses.
    pub(super) fn for_the_next_run(mut self) -> GridState {
        self.forget_cursor();
        (self.top_line, self.top_addr, self.other.top_addr) = (0, None, None);
        (self.came_from, self.lane, self.last_shown) = (None, None, None);
        self
    }
}

/// One layout line on the screen, or in dense mode up to two row lines stacked
/// with half blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScreenRow {
    pub first: u64,
    pub second: Option<u64>,
    /// The terminal row it begins on, from the grid's first, and how many it
    /// takes.
    pub y: u64,
    pub rows: u64,
}

/// Which layout lines go on which terminal rows, starting at line `top`.
/// In dense mode two consecutive row lines share a terminal row, and large
/// squares take several, all of which must fit. A fold always gets one of its
/// own, so its label stays readable, and a group of the memory in RAM begins on
/// one of its own.
pub fn screen_rows(layout: &Layout, top: u64, term_rows: u64, size: SquareSize) -> Vec<ScreenRow> {
    let mut out = Vec::with_capacity(term_rows as usize);
    let (mut line, mut y) = (top, 0);
    while let Some(shown) = layout.line(line) {
        let rows = if shown.has_cells() { size.rows().into() } else { 1 };
        if y + rows > term_rows {
            break;
        }
        let second = (size.is_dense() && layout.goes_on(line + 1)).then_some(line + 1);
        out.push(ScreenRow { first: line, second, y, rows });
        line = second.unwrap_or(line) + 1;
        y += rows;
    }
    out
}

/// The first of the lines that `rows` rows of the terminal have room for right
/// above line `end`.
fn first_above(layout: &Layout, end: u64, rows: u64, size: SquareSize) -> u64 {
    if size == SquareSize::Normal {
        return end.saturating_sub(rows);
    }
    // Of the lines of dense squares, every second one takes no row of its own.
    let (mut first, mut left, mut shared) = (end, rows, false);
    while first > 0 {
        let line = first - 1;
        let taken = match layout.line(line).is_some_and(|line| line.has_cells()) {
            true if shared => 0,
            true => size.rows().into(),
            false => 1,
        };
        let Some(rest) = left.checked_sub(taken) else { break };
        (first, left) = (line, rest);
        shared = size.is_dense() && !shared && layout.goes_on(line);
    }
    first
}

/// Where the map drew its cells, for the mouse: the screen position of the
/// first cell of the first row, the width of a cell, and the layout line each
/// screen row shows (in dense mode, the upper of its two).
#[derive(Clone, Debug)]
pub struct GridHits {
    pub layout: Rc<Layout>,
    pub x: u16,
    pub y: u16,
    /// The first column right of the cells.
    pub right: u16,
    pub cell_w: u16,
    pub geom: Geometry,
    /// The layout line each screen row from `y` shows.
    pub rows: Vec<Option<Line>>,
}

/// Number of layout lines visible from `top` (more than fit when the layout
/// ends early, so that "does everything fit" questions answer yes).
pub(super) fn lines_fitting(layout: &Layout, top: u64, term_rows: u64, size: SquareSize) -> u64 {
    if size == SquareSize::Normal {
        return term_rows;
    }
    let rows = screen_rows(layout, top, term_rows, size);
    let shown = rows.last().map_or(0, |r| r.second.unwrap_or(r.first) + 1 - top);
    if top + shown < layout.total_lines() {
        return shown;
    }
    let left = term_rows - rows.last().map_or(0, |r| r.y + r.rows);
    shown + if size.is_dense() { 2 * left } else { left / u64::from(size.rows()) }
}

impl App {
    /// What the search matches in the model shown, `(address, length,
    /// what)`, in address order, or in that of [`Query::Places`]. Contents are
    /// no part of the model: none.
    pub fn matches(&self, query: &Query) -> Vec<(u64, u64, String)> {
        match query {
            Query::Places(places) => return places.clone(),
            Query::Contents(_) => return Vec::new(),
            _ => {}
        }
        let view = self.view();
        let heap = view.heap();
        let mut out: Vec<(u64, u64, String)> = Vec::new();
        let mut sites: std::collections::HashMap<mlv_core::heap::StackId, String> = Default::default();
        let mut site = |stack| sites.entry(stack).or_insert_with(|| heapview::site_name(heap, stack)).clone();
        for (a, al) in heap.allocations() {
            let hit = match query {
                Query::Size { lo, hi } => (*lo..=*hi).contains(&al.size),
                Query::Thread(t) => al.tid == *t,
                Query::Text(t) => site(al.stack).to_lowercase().contains(t.as_str()),
                Query::Places(_) | Query::Contents(_) => false,
            };
            if hit {
                out.push((a, al.size.max(1), format!("{} {}", format_size(al.size), site(al.stack))));
            }
        }
        for (a, b) in heap.pool_blocks_in(0, u64::MAX) {
            let hit = match query {
                Query::Size { lo, hi } => (*lo..=*hi).contains(&b.size),
                Query::Thread(t) => b.tid == *t,
                Query::Text(t) => b.pool.to_lowercase().contains(t.as_str()),
                Query::Places(_) | Query::Contents(_) => false,
            };
            if hit {
                out.push((a, b.size.max(1), format!("{} of pool {}", format_size(b.size), b.pool)));
            }
        }
        match query {
            Query::Text(t) => out.extend(
                view.vmas()
                    .filter(|v| v.display_name().to_lowercase().contains(t.as_str()))
                    .map(|v| (v.start, v.len(), format!("mapping {}", v.display_name()))),
            ),
            Query::Thread(t) => {
                if let Some((s, e)) = view.threads().get(t).and_then(|th| th.stack) {
                    out.push((s, e - s, format!("stack of thread {t}")));
                }
            }
            Query::Size { .. } | Query::Places(_) | Query::Contents(_) => {}
        }
        out.sort_by_key(|m| m.0);
        out.dedup_by_key(|m| m.0);
        out
    }

    /// `/`: looks for `input` and goes to the first match at or after the
    /// cursor; for contents, once they are found.
    pub(super) fn start_search(&mut self, input: &str) {
        let query = match Pattern::parse(input) {
            Some(Ok(pattern)) => return self.search_contents(pattern, input),
            Some(Err(e)) => Err(e),
            None => Query::parse(input),
        };
        match query {
            Ok(query) => {
                self.contents = None;
                self.trail.new_search();
                self.search = Some(Search::new(query, input));
                self.go_to_match(true, true);
            }
            Err(e) => self.set_status(e),
        }
    }

    /// `n` and `N`: the next or previous match, around the end.
    pub(super) fn next_match(&mut self, forward: bool) {
        let Some(search) = &self.search else {
            self.set_status(
                "you have not searched for anything yet. Press / to search for a size (size 1K-4K, >1M), a thread \
                 (tid N), a name or contents (\"text\", x:de ad, =42)",
            );
            return;
        };
        match &search.query {
            Query::Contents(pattern) => {
                let (pattern, text) = (pattern.clone(), search.text.clone());
                self.next_hit(pattern, &text, forward)
            }
            _ => self.go_to_match(forward, false),
        }
    }

    fn go_to_match(&mut self, forward: bool, here_too: bool) {
        let Some(search) = self.search.clone() else { return };
        let hits = self.matches(&search.query);
        if hits.is_empty() {
            let known = if self.knows_blocks() { "nothing" } else { "no mapping or thread" };
            let unknown = self.unknown_blocks().map_or(String::new(), |why| format!(". {why}"));
            self.set_status(format!("{known} matches {}{unknown}", search.text));
            return;
        }
        // From the word under the hex cursor, or the cursor's cell.
        let (from, step) = match (&self.hex, self.grid.cursor) {
            (Some(h), _) => (h.cursor, 8),
            (None, Some(c)) => (c, self.grid.bytes_per_cell),
            (None, None) => (0, 1),
        };
        let i = match (&search.query, search.shown) {
            (Query::Places(_), None) => 0,
            (Query::Places(_), Some(shown)) if forward => (shown + 1) % hits.len(),
            (Query::Places(_), Some(shown)) => shown.checked_sub(1).unwrap_or(hits.len() - 1),
            _ if forward => {
                let first = if here_too { from } else { from.saturating_add(step) };
                hits.iter().position(|h| h.0 >= first).unwrap_or(0)
            }
            _ => hits.iter().rposition(|h| h.0 < from).unwrap_or(hits.len() - 1),
        };
        if let Some(search) = &mut self.search {
            search.shown = Some(i);
        }
        let (addr, _, what) = hits[i].clone();
        if self.hex.is_some() {
            self.hex_jump(addr, false);
        } else {
            self.jump_to(addr);
        }
        self.trail.went(Jump::Match);
        self.set_status(format!(
            "match {} of {} for {}: {addr:#x} {what} (n, N: next, previous)",
            i + 1,
            hits.len(),
            search.text
        ));
    }

    pub fn geometry(&self) -> Geometry {
        self.geometry_with(self.grid.squares())
    }

    /// How the cells are arranged if their squares are as large as `size`: a row of
    /// them takes the same columns of the screen at every size.
    pub(super) fn geometry_with(&self, size: SquareSize) -> Geometry {
        let g = &self.grid;
        let columns = (g.columns * u64::from(g.squares().columns()) / u64::from(size.columns())).max(1);
        if g.packed {
            // Its rows need no round number of bytes.
            Geometry { bytes_per_cell: g.bytes_per_cell, columns, curve: Curve::Linear }
        } else if g.hilbert && columns >= HILBERT_SIDE {
            Geometry::hilbert(g.bytes_per_cell, columns, HILBERT_SIDE)
        } else {
            Geometry::new(g.bytes_per_cell, columns)
        }
    }

    /// The map's layout for the model shown, at the current granularity:
    /// the one built last while nothing it depends on changed (see
    /// `LayoutMemo`).
    pub fn layout(&self) -> Rc<Layout> {
        if self.grid.packed {
            return self.packed_layout();
        }
        let (geom, fold) = (self.geometry(), !self.grid.true_scale);
        let mut memo = self.layouts.borrow_mut();
        memo.sync(self.view());
        if let Some((g, f, layout)) = &memo.layout
            && (*g, *f) == (geom, fold)
        {
            return layout.clone();
        }
        let layout = Rc::new(Layout::build_at_scale(memo.spans.iter().copied(), geom, fold));
        memo.layout = Some((geom, fold, layout.clone()));
        layout
    }

    /// What the granularity of an overview depends on besides the program's memory.
    pub(super) fn fit_key(&self) -> FitKey {
        let size = self.grid.fit_for;
        FitKey {
            template: self.geometry_with(size).with_bytes_per_cell(FIT_MIN_BYTES_PER_CELL),
            term_rows: self.grid.term_rows,
            size,
            fold: !self.grid.true_scale,
        }
    }

    /// The overview's granularity: the finest from [`FIT_MIN_BYTES_PER_CELL`]
    /// at which every mapping fits on screen, found again only when the
    /// mappings, the space or the arrangement changed. It holds still while the
    /// program maps memory for a moment (see [`Steady`]).
    fn overview_granularity(&self) -> u64 {
        let key = self.fit_key();
        let mut memo = self.layouts.borrow_mut();
        memo.sync(self.view());
        let wanted = match memo.fit {
            Some((k, bytes)) if k == key => bytes,
            _ => self.fit_granularity(&memo.spans, FIT_MIN_BYTES_PER_CELL, key.size),
        };
        memo.fit = Some((key, wanted));
        self.held_size(&mut memo.drawn, key, wanted)
    }

    /// The size that `steady` gives when `wanted` is the right one now. The map is
    /// drawn again when that changes with time alone.
    pub(super) fn held_size<K: PartialEq>(&self, steady: &mut Steady<K>, key: K, wanted: u64) -> u64 {
        let (size, due) = steady.follow(key, wanted, self.playhead(), self.time_passes());
        if let Some(due) = due {
            self.redraw_by_ns(due);
        }
        size
    }

    /// Has both views fitted anew: what they show is not what was there a moment ago.
    pub(super) fn fit_anew(&mut self) {
        self.layouts.get_mut().drawn.forget();
        self.packed.get_mut().fit_anew();
    }

    /// Whether the moment shown moves on without a key.
    fn time_passes(&self) -> bool {
        match self.mode {
            Mode::Live => self.time_moves(),
            Mode::Frozen(_) => false,
            Mode::History { playing, .. } => playing,
        }
    }

    /// Has the views fitted anew, as for a program that begins, if another program was
    /// executed since the last frame or the user went far through time.
    fn notice_jump(&mut self) {
        let executed = self.view().execs().last().map(|&(at, _)| at);
        let now = Shown { at: self.playhead(), passes: self.time_passes(), executed };
        let Some(before) = self.grid.last_shown.replace(now) else { return };
        let far = !(before.passes && now.passes) && before.at.abs_diff(now.at) > SMALLER_NS;
        if far || before.executed != now.executed {
            self.layouts.get_mut().drawn = Steady::default();
            self.packed.get_mut().begin();
        }
    }

    /// Finest granularity from `min` at which all of `spans` fits on screen, in
    /// squares of `size`.
    fn fit_granularity(&self, spans: &[Span], min: u64, size: SquareSize) -> u64 {
        let template = self.geometry_with(size);
        let mut b = min;
        while b < MAX_BYTES_PER_CELL {
            let layout =
                Layout::build_at_scale(spans.iter().copied(), template.with_bytes_per_cell(b), !self.grid.true_scale);
            if lines_fitting(&layout, 0, self.grid.term_rows, size) >= layout.total_lines() {
                return b;
            }
            b *= 2;
        }
        MAX_BYTES_PER_CELL
    }

    /// Called by the renderer with the space it has, before drawing the grid.
    /// Re-fits the overview if needed, places the cursor once data exists (see
    /// [`App::place_cursor`]), scrolls so that the cursor stays visible and tells
    /// the residency scanner what is on screen. Returns the layout to draw.
    pub fn prepare_grid(&mut self, columns: u64, term_rows: u64) -> Rc<Layout> {
        self.grid.columns = columns.max(1);
        self.grid.term_rows = term_rows.max(1);
        self.notice_jump();
        if self.grid.packed {
            self.prepare_packed();
        } else if self.grid.fit {
            self.grid.bytes_per_cell = self.overview_granularity();
        }
        self.seek_place();
        self.place_cursor();
        let layout = self.layout();
        self.scroll_to_cursor(&layout);
        if self.hex.is_none() {
            self.publish_focus(&layout);
        }
        layout
    }

    /// Keeps the cursor at the start of a cell. Until the user moves it, or
    /// chooses something in its cell, that is the cell in which the first mapping
    /// begins, or the first memory that this view shows. Cells get smaller as the
    /// overview is fitted again, and the one at the start of a larger cell may lie
    /// before every mapping.
    fn place_cursor(&mut self) {
        if self.grid.printed {
            return;
        }
        let chosen = self.picked.is_some() || self.selection.is_some() || self.hex.is_some();
        let unmoved = self.grid.is_where_it_was_put() && !chosen;
        let first = match self.grid.packed {
            true => self.first_in_ram(),
            false => self.view().first_vma().map(|v| v.start),
        };
        let first = first.filter(|_| unmoved);
        self.grid.cursor = first.or(self.grid.cursor).map(|at| self.geometry().cell_base(at));
        self.grid.placed = self.grid.cursor.filter(|_| unmoved);
    }

    /// Tells the residency scanner which address range is on screen, and
    /// keeps it for the minimap.
    fn publish_focus(&self, layout: &Layout) {
        let ranges = self.lines_shown().filter_map(|line| layout.range(line));
        // Those of the memory in RAM are in the order of its uses.
        if let Some((s, e)) = ranges.reduce(|a, b| (a.0.min(b.0), a.1.max(b.1))) {
            self.shown.set(Some((s, e)));
            if let Some(focus) = &self.focus {
                focus.set(s, e);
            }
        }
    }

    /// The lines of the layout that are on the screen.
    pub(super) fn lines_shown(&self) -> std::ops::Range<u64> {
        self.grid.top_line..self.grid.top_line + self.grid.rows_visible
    }

    /// The line that shows the cursor: that of its cell, or a fold.
    fn cursor_line(&self, layout: &Layout) -> Option<u64> {
        layout.nearest_line(self.grid.cursor?)
    }

    /// The fold the cursor is on, `[start, end)`, if its address is folded
    /// away. The keys that move the cursor step over folds; a jump or a
    /// click puts it on one.
    pub fn cursor_fold(&self) -> Option<(u64, u64, Fold)> {
        let layout = self.layout();
        match layout.line(layout.line_showing(self.grid.cursor?)?)? {
            Line::Fold { start, end, what } => Some((start, end, what)),
            Line::Row { .. } | Line::Packed { .. } => None,
        }
    }

    fn fitting(&self, layout: &Layout, top: u64) -> u64 {
        lines_fitting(layout, top, self.grid.term_rows, self.grid.squares())
    }

    /// Shows `line` of `layout` first, and holds the view there by the
    /// address the line starts at.
    pub(super) fn place_top(&mut self, layout: &Layout, line: u64) {
        self.grid.top_line = line;
        self.grid.top_addr = layout.line_start(line);
    }

    pub(super) fn scroll_to_cursor(&mut self, layout: &Layout) {
        // The first line on a screen whose last one is right above `end`.
        let (rows, size) = (self.grid.term_rows, self.grid.squares());
        let top_for = |end: u64| first_above(layout, end, rows, size).min(end.saturating_sub(1));
        let max_top = top_for(layout.total_lines());
        // The line index of the same place changes when mappings appear or go
        // away above it: find the place by its address. An address no longer
        // in the layout snaps to its nearest line.
        let held = self.grid.top_addr.and_then(|a| layout.nearest_line(a));
        let mut top = held.unwrap_or(self.grid.top_line).min(max_top);
        if let Some(line) = self.cursor_line(layout) {
            if line < top {
                top = line;
            } else if line >= top + self.fitting(layout, top) {
                top = top_for(line + 1);
            }
        }
        self.place_top(layout, top);
        self.grid.rows_visible = self.fitting(layout, top).min(layout.total_lines().saturating_sub(top)).max(1);
    }

    /// Next row line from `line` in direction `dir` (±1), skipping folds.
    fn step_row(layout: &Layout, line: u64, dir: i64) -> Option<u64> {
        layout.row_line_from(line.checked_add_signed(dir)?, dir)
    }

    /// Moves the cursor by `dx` cells and `dy` rows. Horizontal moves wrap to
    /// the neighbouring row, and both directions jump over folds. From a
    /// fold, a step to the side goes to the cell before it or after it.
    pub fn move_cursor(&mut self, dx: i64, dy: i64) {
        let layout = self.layout();
        if let Some(packed) = layout.packed() {
            self.move_among_packed(packed, dx, dy);
            return self.scroll_to_cursor(&layout);
        }
        let geom = layout.geometry();
        let (Some(cursor), Some(mut line)) = (self.grid.cursor, self.cursor_line(&layout)) else { return };
        let w = geom.columns as i64;
        let mut col = match layout.line_of_addr(cursor) {
            Some(_) => geom.position(cursor).0 as i64,
            None if dx > 0 => w - 1,
            None => 0,
        };
        for _ in 0..dy.unsigned_abs() {
            match Self::step_row(&layout, line, dy.signum()) {
                Some(l) => line = l,
                None => break,
            }
        }
        col += dx;
        while col >= w {
            match Self::step_row(&layout, line, 1) {
                Some(l) => {
                    line = l;
                    col -= w;
                }
                None => col = w - 1,
            }
        }
        while col < 0 {
            match Self::step_row(&layout, line, -1) {
                Some(l) => {
                    line = l;
                    col += w;
                }
                None => col = 0,
            }
        }
        if let Some(Line::Row { base, sub }) = layout.line(line) {
            self.grid.cursor = Some(geom.cell_at(base, col as u64, sub));
        }
        self.scroll_to_cursor(&layout);
    }

    pub(super) fn move_to_line(&mut self, target: LineTarget) {
        let layout = self.layout();
        let line = match target {
            LineTarget::First => layout.row_line_from(0, 1),
            LineTarget::Last => layout.row_line_from(layout.total_lines().saturating_sub(1), -1),
        };
        self.grid.cursor = line.and_then(|line| layout.line_start(line)).or(self.grid.cursor);
        self.scroll_to_cursor(&layout);
    }

    /// Changes the granularity, keeping the cursor on the same screen row.
    /// Zooming in, the cursor goes where `landing` says inside its cell;
    /// zooming out, the larger cell holds its address. Where the cursor
    /// leaves the cell holding its address, the status line says where it
    /// went and why.
    pub(super) fn set_bytes_per_cell(&mut self, bytes: u64, remember: bool, landing: Landing) {
        let bytes = bytes.clamp(MIN_BYTES_PER_CELL, MAX_BYTES_PER_CELL);
        if bytes == self.grid.bytes_per_cell && !self.grid.fit {
            return;
        }
        let above = self.rows_above_cursor();
        if remember {
            self.grid.history.push(self.grid.bytes_per_cell);
        }
        let before = self.grid.bytes_per_cell;
        self.grid.fit = false;
        self.grid.bytes_per_cell = bytes;
        let mut moved = None;
        if let Some(c) = self.grid.cursor {
            let end = c.saturating_add(before);
            let aim = self.grid.aim.filter(|a| (c..end).contains(a));
            let found = if aim.is_none() && bytes < before { self.landing_in(c, end, landing) } else { None };
            // The view of the memory in RAM has no cell for any other.
            let found = match self.grid.packed && bytes < before {
                true => self.landing_in_ram(aim.or(found.map(|(at, _)| at)).unwrap_or(c), c, end).or(found),
                false => found,
            };
            let aim = aim.filter(|&aim| found.is_none_or(|(at, _)| at == aim));
            let at = aim.or(found.map(|(a, _)| a)).unwrap_or(c);
            let geom = self.geometry();
            self.grid.cursor = Some(geom.cell_base(at));
            moved = found.filter(|&(a, _)| geom.cell_base(a) != geom.cell_base(c)).map(|(a, what)| (a - c, a, what));
        }
        self.put_cursor_below(above);
        if let Some((into, addr, what)) = moved {
            self.set_status(format!(
                "the cursor moved to the first {} in the cell, {} further on, at {addr:#x} (z: change this)",
                what.phrase(),
                format_size(into)
            ));
        }
    }

    /// `+`, Enter and the wheel: zooms in, the cursor going where `z` says.
    pub(super) fn zoom_in(&mut self) {
        if self.grid.bytes_per_cell <= FINEST_ZOOM {
            self.set_status(format!(
                "+ stops at {} per cell. For smaller cells, down to 1 byte, press =. To see the bytes, press x",
                format_size(FINEST_ZOOM)
            ));
            return;
        }
        self.set_bytes_per_cell(zoomed_in(self.grid.bytes_per_cell), true, self.grid.landing);
    }

    pub(super) fn zoom_out(&mut self) {
        if self.grid.bytes_per_cell >= MAX_BYTES_PER_CELL {
            self.set_status("you can't zoom out any further");
            return;
        }
        self.set_bytes_per_cell(zoomed_out(self.grid.bytes_per_cell), true, self.grid.landing);
    }

    pub(super) fn zoom_back(&mut self) {
        match self.grid.history.pop() {
            Some(b) => self.set_bytes_per_cell(b, false, self.grid.landing),
            None => self.set_status("there is no previous zoom level"),
        }
    }

    /// `z`: the next way for zooming in to place the cursor.
    pub(super) fn cycle_landing(&mut self) {
        self.grid.landing = self.grid.landing.next();
        self.set_status(format!("{} (z: change this)", self.grid.landing.describe()));
    }

    /// Where zooming in into `[start, end)` puts the cursor, the way
    /// `landing` says, with what is there; `None` keeps the cursor's
    /// address.
    fn landing_in(&self, start: u64, end: u64, landing: Landing) -> Option<(u64, LandedOn)> {
        match landing {
            Landing::Data => self.first_data(start, end),
            Landing::Mapped => {
                self.view().overlapping(start, end).next().map(|v| (v.start.max(start), LandedOn::Mapped))
            }
            Landing::Address => None,
        }
    }

    /// The first data of `[start, end)` and what it is. Data is what a
    /// cell's bar counts:
    ///
    /// - while ripples spread, where they started and the blocks they reached;
    /// - in solo mode, where the color mode shows it, the blocks the solo
    ///   keeps;
    /// - while allocations are traced, the live blocks, in memory that
    ///   holds them or belongs to the allocator;
    /// - elsewhere, mappings the program can use.
    ///
    /// The allocator's memory without a live block (free, or from before
    /// tracing) and memory without access (a guard page, the reserved rest
    /// of an arena) hold none. A cell without any data still lands on its
    /// first mapped byte: the map draws something there, and nothing
    /// where no mapping is. A block reaching into the range counts from
    /// `start`.
    pub fn first_data(&self, start: u64, end: u64) -> Option<(u64, LandedOn)> {
        if let Some(at) = self.ripple_shown().and_then(|ripple| ripple.first_lit(start, end)) {
            return Some((at, LandedOn::Lit));
        }
        let view = self.view();
        let heap = view.heap();
        let solo_shown = self.color_mode.is_heap() && self.color_mode != ColorMode::Diff;
        if let Some(solo) = self.solo.as_ref().filter(|_| solo_shown) {
            let by = if self.color_mode == ColorMode::Thread { CountBy::Thread } else { CountBy::Site };
            if let Some(a) = Holders::new(heap, by, Some(solo)).first_kept(start, end) {
                return Some((a.max(start), LandedOn::Soloed));
            }
        }
        let knows_blocks = self.knows_blocks();
        let arenas = view.arenas();
        for v in view.overlapping(start, end) {
            let (s, e) = (v.start.max(start), v.end.min(end));
            if knows_blocks {
                if let Some((a, _)) = heap.overlapping(s, e).next() {
                    return Some((a.max(s), LandedOn::Block));
                }
                if arenas.of(v).is_some() {
                    continue;
                }
            }
            if !v.perms.is_none() {
                return Some((s, LandedOn::Mapped));
            }
        }
        self.landing_in(start, end, Landing::Mapped)
    }

    /// Draws the cells as large as the user wants them at the start.
    pub(crate) fn start_size(&mut self) {
        match SquareSize::at_start() {
            Ok(size) => self.grid.size = size,
            Err(text) => self.set_status(text),
        }
    }

    /// `*` and `_`: draws the squares in the next size, each for as much memory as
    /// before. The one under the cursor stays under it.
    pub(super) fn resize_squares(&mut self, larger: bool) {
        let (next, said) = self.grid.squares().next(larger, self.grid.room);
        next.into_iter().for_each(|size| self.set_size(size));
        self.set_status(said);
    }

    /// `D`: dense squares, or those from before.
    pub(super) fn toggle_dense(&mut self) {
        let dense = self.grid.size.is_dense();
        if !dense {
            self.grid.before_dense = self.grid.size;
        }
        let size = if dense { self.grid.before_dense } else { SquareSize::Dense };
        self.grid.fit_for = size.min(SquareSize::Normal);
        self.set_size(size);
        self.set_status(if dense { "dense mode off" } else { "dense mode: two cells per character" });
    }

    /// Draws the squares as large as `size`, with the cursor's as high on the screen
    /// as before.
    pub(super) fn set_size(&mut self, size: SquareSize) {
        let above = self.rows_above_cursor();
        self.grid.columns = self.geometry_with(self.grid.with_room(size)).columns;
        self.grid.size = size;
        self.put_cursor_below(above);
    }

    /// The rows of the screen above the cursor's.
    pub(super) fn rows_above_cursor(&self) -> Option<u64> {
        let layout = self.layout();
        let line = self.cursor_line(&layout)?;
        let shown = screen_rows(&layout, self.grid.top_line, self.grid.term_rows, self.grid.squares());
        shown.iter().find(|r| r.first == line || r.second == Some(line)).map(|r| r.y)
    }

    /// Scrolls so that there are `rows` rows of the screen above the cursor's
    /// again, as far as the layout has lines there.
    pub(super) fn put_cursor_below(&mut self, rows: Option<u64>) {
        let layout = self.layout();
        if let (Some(rows), Some(line)) = (rows, self.cursor_line(&layout)) {
            let top = first_above(&layout, line, rows, self.grid.squares());
            self.place_top(&layout, top);
        }
        self.scroll_to_cursor(&layout);
    }

    /// Draws the squares as large as `other` does, on the same screen.
    pub(super) fn adopt_size(&mut self, other: &GridState) {
        (self.grid.room, self.grid.widths) = (other.room, other.widths);
        (self.grid.before_dense, self.grid.fit_for) = (other.before_dense, other.fit_for);
        if self.grid.size != other.size {
            self.set_size(other.size);
        }
    }

    pub(super) fn fit_overview(&mut self) {
        let size = self.grid.squares();
        (self.grid.fit, self.grid.fit_for) = (true, size.min(SquareSize::Normal));
        self.grid.history.clear();
        self.fit_anew();
        let what = if self.grid.packed { self.packed_whole() } else { "the whole address space" };
        self.set_status(match size.is_large() {
            false => format!("{what} now fits on the screen"),
            true => format!("with cells of the normal size (_), {what} now fits on the screen"),
        });
    }

    /// The selected range, `[start, end)`: from the anchor's cell to the
    /// cursor's, both included, at the current granularity.
    pub fn selected_range(&self) -> Option<(u64, u64)> {
        let (anchor, cursor) = (self.selection?, self.grid.cursor?);
        let geom = self.geometry();
        let (a, c) = (geom.cell_base(anchor), geom.cell_base(cursor));
        Some((a.min(c), a.max(c).saturating_add(geom.bytes_per_cell)))
    }

    /// `v`: starts a selection at the cursor's cell, or ends it.
    pub(super) fn toggle_selection(&mut self) {
        if self.selection.take().is_some() {
            self.forget_selection();
            self.set_status("selection ended");
            return;
        }
        let Some(cursor) = self.grid.cursor else { return };
        self.selection = Some(cursor);
        self.set_status(
            "selecting: move the cursor to the other end (Z: fit to screen, B: history, p: pointers into \
                         it, v or Esc: end)",
        );
    }

    /// `Z` on memory that folds, where no size of cell would show more of it:
    /// says so, and returns whether it did.
    fn fit_is_folded(&mut self, spans: &[Span]) -> bool {
        let folded = !self.grid.true_scale && !spans.is_empty() && spans.iter().all(|s| s.fold.is_some());
        if folded {
            self.set_status("the map folds this memory into one line. Press u to unfold it, then Z to fit it");
        }
        folded
    }

    /// The mapped parts of `[start, end)` fill the screen, from its top on, with the
    /// cursor at `cursor`. False if nothing can be seen of them, which the status
    /// line then says.
    pub(super) fn fit_range(&mut self, start: u64, end: u64, cursor: u64) -> bool {
        if self.grid.packed {
            return self.fit_in_ram(start, end, cursor);
        }
        let mut parts: Vec<Span> = self
            .view()
            .overlapping(start, end)
            .map(|v| Span { start: v.start.max(start), end: v.end.min(end), ..span_of(v) })
            .collect();
        if self.fit_is_folded(&parts) {
            return false;
        }
        if parts.is_empty() {
            parts.push(Span::drawn(start, end));
        }
        let b = self.fit_granularity(&parts, MIN_BYTES_PER_CELL, self.grid.squares());
        self.set_bytes_per_cell(b, true, Landing::Address);
        let geom = self.geometry();
        self.grid.cursor = Some(geom.cell_base(cursor));
        let layout = self.layout();
        if let Some(line) = layout.line_of_addr(geom.cell_base(start)) {
            self.place_top(&layout, line);
        }
        self.scroll_to_cursor(&layout);
        true
    }

    /// `Z` with a selection: the selection's mapped parts fill the screen.
    pub(super) fn fit_selection(&mut self) {
        let Some((start, end)) = self.selected_range() else { return };
        if !self.fit_range(start, end, end - 1) {
            return;
        }
        // The selection keeps its ends: the anchor at its start, the
        // cursor at its last cell, whether or not that is in RAM.
        self.selection = Some(start);
        self.grid.cursor = Some(self.geometry().cell_base(end - 1));
        let all = format!("the selection {start:#x}…{end:#x} ({})", format_size(end - start));
        self.set_status(format!("{} now fits on the screen", self.shown_of(&all)));
    }

    /// The mapping under the cursor, or when its cell starts before one, the
    /// first mapping in the cell: the one the inspector describes.
    fn mapping_in_cell(&self) -> Option<&Vma> {
        let (start, end) = self.cursor_cell()?;
        self.view().vma_at(start).or_else(|| self.view().overlapping(start, end).next())
    }

    /// Whether the mapping under the cursor fills the map, as `Z` makes it.
    pub fn is_fitted(&self) -> bool {
        let fitting = |v: &Vma| match self.grid.packed {
            true => self.size_fitting(v.start, v.end),
            false => Some(self.fit_granularity(&[span_of(v)], MIN_BYTES_PER_CELL, self.grid.squares())),
        };
        !self.grid.fit && self.mapping_in_cell().is_some_and(|v| fitting(v) == Some(self.grid.bytes_per_cell))
    }

    /// `Z` without a selection: the mapping under the cursor fills the screen.
    pub(super) fn fit_vma(&mut self) {
        let Some(vma) = self.mapping_in_cell().cloned() else {
            self.set_status("there is no mapping under the cursor");
            return;
        };
        if self.grid.packed {
            self.fit_in_ram(vma.start, vma.end, vma.start);
            return;
        }
        let span = span_of(&vma);
        if self.fit_is_folded(&[span]) {
            return;
        }
        let b = self.fit_granularity(&[span], MIN_BYTES_PER_CELL, self.grid.squares());
        self.grid.cursor = Some(vma.start);
        self.set_bytes_per_cell(b, true, Landing::Address);
        let layout = self.layout();
        if let Some(line) = self.cursor_line(&layout) {
            self.place_top(&layout, line);
        }
        self.scroll_to_cursor(&layout);
    }

    /// Jumps to the next (or previous) mapping that starts outside the
    /// cursor's cell, so that the jump is visible even at coarse zoom.
    pub(super) fn jump_vma(&mut self, forward: bool) {
        let Some((start, end)) = self.seen_from() else { return };
        // In the hex view the previous one is not the one that holds the byte.
        let inside = self.hex.as_ref().and_then(|_| self.view().vma_at(start));
        let start = inside.map_or(start, |v| v.start);
        if self.grid.packed && self.hex.is_none() {
            return self.jump_vma_in_ram((start, end), forward);
        }
        let target = if forward { self.view().next_vma(end - 1) } else { self.view().prev_vma(start) };
        match target.map(|v| v.start) {
            Some(addr) => self.move_to(addr),
            None => self.set_status(if forward { "this is the last mapping" } else { "this is the first mapping" }),
        }
    }

    /// `E`: the latest wrong free on the map, where the inspector tells it with
    /// the stacks of the frees.
    pub(super) fn show_latest_error(&mut self) {
        let latest = heapview::settled_errors(self.view().heap(), self.errors_now()).last().map(|e| e.addr);
        match latest {
            Some(addr) => self.jump_to(addr),
            None if self.view().heap().checks_frees() => self.set_status("there were no bad frees so far"),
            None => self.set_status("memlive can only check frees if it started the program and no events were lost"),
        }
    }

    /// Shows the Map tab, and from another tab the map itself: a whole
    /// inspector left open there would cover what was asked for.
    pub(super) fn show_map(&mut self) {
        if self.tab != Tab::Map {
            self.inspector.open = false;
        }
        self.tab = Tab::Map;
    }

    /// Goes to `addr` on the Map tab, from where `Esc` leads back.
    pub fn jump_to(&mut self, addr: u64) {
        self.trail.went(Jump::Place);
        self.move_to(addr);
    }

    /// Puts the cursor on `addr` and shows the Map tab. The hex view, if it is
    /// open there, shows `addr` too, and Backspace what it showed.
    pub(super) fn move_to(&mut self, addr: u64) {
        self.show_map();
        self.grid.cursor = Some(self.geometry().cell_base(addr));
        self.grid.aim = Some(addr);
        // The inspector shows the block at `addr` (`picked_block`).
        self.picked = None;
        let layout = self.layout();
        self.scroll_to_cursor(&layout);
        self.hex_jump(addr, true);
    }

    /// Looks at the map as `then` did: at its scale, from its place, and with or
    /// without the memory that is not in RAM. How the map is drawn stays as the user
    /// has it by now.
    pub(super) fn look_again(&mut self, then: GridState) {
        let GridState { packed, other, came_from, lane, .. } = then;
        let GridState { bytes_per_cell, fit, cursor, placed, aim, top_line, top_addr, history, .. } = then;
        let now = std::mem::take(&mut self.grid);
        let switches = packed != now.packed;
        self.grid = GridState { bytes_per_cell, fit, cursor, placed, aim, top_line, top_addr, history, ..now };
        (self.grid.packed, self.grid.other) = (packed, other);
        (self.grid.came_from, self.grid.lane) = (came_from, lane);
        if switches {
            self.fit_anew();
        }
    }

    /// The `g` prompt: a hex address, or else part of the name of a mapping, a
    /// function or a variable. A mapping comes first if the name of its file has
    /// the text in it. If only the file's directories have it, the functions and
    /// variables come first: a program in `/src/visitor` may have a `visit`.
    pub(super) fn goto(&mut self, input: &str) {
        let input = input.trim();
        if input.is_empty() {
            return;
        }
        if let Some(addr) = parse_addr(input) {
            if self.hex.is_some() {
                self.trail.went(Jump::Place);
                self.hex_jump(addr, true);
                return;
            }
            self.jump_to(addr);
            if self.view().vma_at(addr).is_none() {
                let shown = self.layout().line_showing(addr).is_some();
                let instead = if shown { "" } else { "; showing the nearest row" };
                self.set_status(format!("{addr:#x} is not {}{instead}", self.mapped()));
            }
            return;
        }
        let hit = self.mapping_named(input);
        if !matches!(hit, Some((NameFit::Whole | NameFit::PartOfFile, ..))) {
            match self.goto_symbol(input) {
                Ok(()) => return,
                Err(why) if hit.is_none() => return self.set_status(why),
                Err(_) => {}
            }
        }
        if let Some((_, start, name)) = hit {
            self.jump_to(start);
            self.set_status(format!("{name} at {start:#x}"));
        }
    }

    /// The mapping whose name fits `input` best, with how well, its start and its
    /// name. Of several that fit as well, it is the next after the cursor, around
    /// the end.
    fn mapping_named(&self, input: &str) -> Option<(NameFit, u64, String)> {
        let needle = input.to_lowercase();
        let after = self.grid.cursor.unwrap_or(0);
        let fits = self.view().vmas().filter_map(|v| Some((name_fit(v, &needle)?, v.start <= after, v)));
        let (fit, _, v) = fits.min_by_key(|(fit, before, v)| (*fit, *before, v.start))?;
        Some((fit, v.start, v.display_name().to_string()))
    }

    /// `g` with a name that no mapping's file has: the functions and variables
    /// named so in the files the program maps, or failing any, those whose names
    /// contain it. `n` and `N` then go through them. If there are none, the error
    /// says so.
    fn goto_symbol(&mut self, input: &str) -> Result<(), String> {
        let Some(finder) = self.symbols.clone() else { return Err(format!("no mapping matches {input:?}")) };
        let files: Vec<MappedFile> = self
            .view()
            .vmas()
            .filter_map(|v| {
                // A memory file (the preload agent's library) has no path to
                // open.
                let path = v.name.as_deref().filter(|n| n.starts_with('/') && !n.starts_with("/memfd:"))?;
                if v.inode == 0 {
                    return None;
                }
                let path = file_path(path).to_string();
                Some(MappedFile { path, start: v.start, end: v.end, offset: v.offset, inode: v.inode })
            })
            .collect();
        let found = finder.find(input, &files);
        let skipped = match found.skipped.as_slice() {
            [] => String::new(),
            [(path, why)] => format!("; not searched: {} ({why})", short_path(path)),
            more => format!("; {} files not searched, such as {} ({})", more.len(), short_path(&more[0].0), more[0].1),
        };
        if found.found.is_empty() {
            return Err(format!(
                "no mapping, function or variable matches {input:?} (a function that was inlined everywhere has no \
                 address){skipped}"
            ));
        }
        let places = found
            .found
            .iter()
            .map(|s| {
                let size = if s.size > 0 { format!(", {}", format_size(s.size)) } else { String::new() };
                (s.addr, s.size.max(1), format!("{} {} ({}{size})", s.kind.word(), s.name, short_path(&s.path)))
            })
            .collect();
        self.contents = None;
        self.trail.new_search();
        self.search = Some(Search::new(Query::Places(places), input));
        self.go_to_match(true, true);
        let mut notes = String::new();
        if !found.exact {
            notes.push_str("; there is no exact match, but these names contain it");
        }
        if found.more > 0 {
            notes.push_str(&format!("; {} more not listed", found.more));
        }
        notes.push_str(&skipped);
        if let Some((text, _)) = self.status.as_mut() {
            text.push_str(&notes);
        }
        Ok(())
    }

    pub(super) fn set_granularity(&mut self, input: &str) {
        match parse_size(input) {
            Some(b) if b.is_power_of_two() => {
                self.set_bytes_per_cell(b, true, self.grid.landing);
                if !(MIN_BYTES_PER_CELL..=MAX_BYTES_PER_CELL).contains(&b) {
                    self.set_status(format!(
                        "a cell must be between {} and {}",
                        format_size(MIN_BYTES_PER_CELL),
                        format_size(MAX_BYTES_PER_CELL)
                    ));
                }
            }
            Some(b) => self.set_status(format!(
                "{} is not a power of two; try {}",
                format_size(b),
                format_size(b.next_power_of_two())
            )),
            None => self.set_status(format!("{input:?} is not a size (examples: 16, 4K, 2M)")),
        }
    }

    /// The map's cell at screen position `(x, y)`, as last drawn.
    pub fn cell_at(&self, x: u16, y: u16) -> Option<u64> {
        let (h, line) = self.line_at(x, y)?;
        let col = ((x - h.x) / h.cell_w) as u64;
        match line {
            Line::Row { base, sub } => (col < h.geom.columns).then(|| h.geom.cell_at(base, col, sub)),
            Line::Packed { start } => h.layout.cell(h.layout.line_of_addr(start)?, col),
            Line::Fold { .. } => None,
        }
    }

    /// Where the fold drawn at screen position `(x, y)` starts.
    pub(super) fn fold_at(&self, x: u16, y: u16) -> Option<u64> {
        match self.line_at(x, y)?.1 {
            Line::Fold { start, .. } => Some(start),
            Line::Row { .. } | Line::Packed { .. } => None,
        }
    }

    /// The layout line at screen position `(x, y)`, as last drawn.
    fn line_at(&self, x: u16, y: u16) -> Option<(&GridHits, Line)> {
        let h = self.grid_hits.as_ref()?;
        if x < h.x || x >= h.right || y < h.y {
            return None;
        }
        Some((h, (*h.rows.get((y - h.y) as usize)?)?))
    }

    /// The cursor's cell, `[start, end)`.
    pub fn cursor_cell(&self) -> Option<(u64, u64)> {
        self.grid.cursor.map(|c| (c, c.saturating_add(self.grid.bytes_per_cell)))
    }

    /// Where the keys that go to the next or previous thing start from: the
    /// cursor's cell, or in the hex view the byte under its cursor.
    fn seen_from(&self) -> Option<(u64, u64)> {
        let byte = self.hex.as_ref().map(|hex| (hex.cursor, hex.cursor.saturating_add(1)));
        byte.or_else(|| self.cursor_cell())
    }

    /// `i` and `I` on the map: the next or previous block of the cursor's
    /// cell, whose call stack the inspector shows.
    pub(super) fn pick_block(&mut self, step: i64) {
        let Some(cursor) = self.grid.cursor else { return };
        let end = cursor.saturating_add(self.grid.bytes_per_cell);
        if end - cursor > heapview::BLOCK_LIST_MAX_CELL {
            self.set_status("zoom in first (+): memlive only lists the blocks in cells of 64 KiB or less");
            return;
        }
        let blocks = heapview::cell_blocks(self.view().heap(), cursor, end);
        let n = blocks.len();
        if n == 0 {
            self.set_status("there is no traced block in this cell");
            return;
        }
        let next = (self.picked_block(cursor, &blocks) as i64 + step).rem_euclid(n as i64) as usize;
        self.picked = Some((cursor, next));
        self.set_status(format!("block {} of {n} in this cell (i: next, I: previous)", next + 1));
    }

    /// The index, among `blocks` (those of the cell at `cell`, as
    /// [`heapview::cell_blocks`] lists them), of the block the inspector
    /// shows: the one `i` picked, else the one holding the address a jump
    /// went to, else the first. A pick ends once the cursor moves.
    pub fn picked_block(&self, cell: u64, blocks: &[CellBlock]) -> usize {
        let last = blocks.len().saturating_sub(1);
        match self.picked {
            Some((at, i)) if at == cell => i.min(last),
            _ => {
                let end = cell.saturating_add(self.grid.bytes_per_cell);
                let aim = self.grid.aim.filter(|a| (cell..end).contains(a));
                aim.and_then(|a| blocks.iter().position(|b| b.addr <= a && a < b.addr.saturating_add(b.size.max(1))))
                    .unwrap_or(0)
            }
        }
    }

    /// `s` on the map: keep only the site or thread holding the most bytes
    /// under the cursor, as the cell is drawn, or end solo mode.
    pub(super) fn toggle_solo(&mut self) {
        if self.solo.is_some() {
            return self.set_solo(None);
        }
        let Some(cursor) = self.grid.cursor else { return };
        let by = if self.color_mode == ColorMode::Thread { CountBy::Thread } else { CountBy::Site };
        let mut holders = Holders::new(self.view().heap(), by, None);
        let solo = match holders.count(cursor, cursor.saturating_add(self.grid.bytes_per_cell)).top {
            None => {
                self.set_status("there is no traced block under the cursor to solo");
                return;
            }
            Some((Holder::Untraced, _)) => {
                self.set_status(
                    "memlive does not know the thread of these blocks, because it found them with a heap \
                                 walk. Press s on a traced block",
                );
                return;
            }
            Some((Holder::Thread(tid), _)) => Solo::Thread(tid),
            Some((Holder::Site(i), _)) => Solo::Site(holders.name(i).to_string()),
        };
        self.set_solo(Some(solo));
    }

    /// Keeps only the blocks of `solo` on the map, or ends that.
    pub(super) fn set_solo(&mut self, solo: Option<Solo>) {
        let Some(solo) = solo else {
            self.solo = None;
            return self.set_status("solo off");
        };
        if !self.color_mode.is_heap() {
            self.color_mode = ColorMode::Site;
        }
        let label = match &solo {
            Solo::Site(n) => format!("site {}", heapview::short_name(n)),
            Solo::Thread(t) => format!("thread {t}"),
            Solo::Kept(kept) => format!("kept by {}", kept.name),
        };
        self.solo = Some(solo);
        self.set_status(format!("solo: {label} (s: end)"));
    }

    /// `d`: take the current heap as the baseline to compare with, or drop it.
    pub(super) fn toggle_diff(&mut self) {
        if self.diff.take().is_some() {
            if self.color_mode == ColorMode::Diff {
                self.color_mode = ColorMode::Site;
            }
            self.set_status("baseline removed");
            return;
        }
        if self.view().heap().since_ns.is_none() {
            self.set_status("a baseline needs allocation tracing (use `memlive run`, or root)");
            return;
        }
        let ts = self.playhead();
        self.diff = Some(Baseline { heap: self.view().heap().clone(), ts_ns: ts });
        self.color_mode = ColorMode::Diff;
        self.set_status(format!(
            "baseline set at +{:.1}s. Green has grown since then, orange has shrunk. The Sites tab shows the growth \
             (d: end)",
            self.timeline.rel(ts)
        ));
    }

    /// `{` and `}`: the previous or next traced block. In a cell that lists
    /// its blocks, steps go from the block the inspector shows, so that
    /// each block of the cell comes in turn. A larger cell lists none: steps
    /// go from the cell to the nearest cell holding a block. The cursor goes
    /// to the block, and the inspector and the status line name it.
    pub(super) fn jump_allocation(&mut self, forward: bool) {
        let Some((cursor, cell_end)) = self.seen_from() else { return };
        let heap = self.view().heap();
        let shown = (cell_end - cursor <= heapview::BLOCK_LIST_MAX_CELL)
            .then(|| {
                let blocks = heapview::cell_blocks(heap, cursor, cell_end);
                blocks.get(self.picked_block(cursor, &blocks)).map(|b| b.addr)
            })
            .flatten();
        let next = match (shown, forward) {
            (Some(a), true) => heap.next_after(a),
            (Some(a), false) => heap.prev_before(a),
            (None, true) => heap.next_after(cell_end.saturating_sub(1)),
            (None, false) => heap.prev_before(cursor),
        };
        let Some((a, al)) = next.map(|(a, al)| (a, *al)) else {
            self.set_status(match self.unknown_blocks() {
                Some(why) if !self.knows_blocks() => why.into_owned(),
                Some(why) => format!("there are no more known blocks in this direction. {why}"),
                None => "there are no more blocks in this direction".to_string(),
            });
            return;
        };
        let of = match self.core {
            Some(_) => String::new(),
            None => format!(" of {}", heapview::short_name(&heapview::site_name(heap, al.stack))),
        };
        self.move_to(a);
        self.set_status(format!("{a:#x}: {} block{of} ({{: previous, }}: next)", format_size(al.size)));
    }
}

pub(super) enum LineTarget {
    First,
    Last,
}
