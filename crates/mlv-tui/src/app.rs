//! Application state and input handling, independent of drawing.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender};
use std::time::{Duration, Instant};

use mlv_core::contents::{Capture, CaptureRequest, MAX_CAPTURE_BYTES, Missing, PageCopy};
use mlv_core::focus::Focus;
use mlv_core::layout::{Geometry, Layout, Line, MAX_BYTES_PER_CELL, MIN_BYTES_PER_CELL};
use mlv_core::memory::MemoryReader;
use mlv_core::pages::{PAGE_SIZE, PageFlags};
use mlv_core::pointers::{PointerHit, PointerScanner, Reachability};
use mlv_core::symbols::{MappedFile, SymbolFinder};
use mlv_core::units::{format_size, parse_addr, parse_size};
use mlv_core::walk::{DOES_NOT_FIT, WalkBound};
use mlv_core::{Body, Event, Message, Model, Vma};
use mlv_format::Player;
use mlv_format::biography::{self, Biography};
use ratatui::crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};

use crate::eventfilter::EventFilter;
use crate::flashes::Flashes;
use crate::heapview::{self, Baseline, SiteSort, SitesLine, Solo};
use crate::history::{Mark, Mode, Moment, RecordingInfo, Sample, Timeline, Watch, describe};
use crate::legend::LegendMemory;
use crate::palette::{ColorMode, KeyedHues, detect_truecolor};
use crate::timeview::TimeView;

/// Zoom steps multiply or divide the granularity by this factor.
pub const ZOOM_FACTOR: u64 = 4;
/// Shift + arrow moves this many cells or rows at once.
pub const BIG_STEP: i64 = 8;
const STATUS_TTL: Duration = Duration::from_secs(4);
/// Tile side of the Hilbert layout: 8 × 8 cells per tile.
pub const HILBERT_SIDE: u64 = 8;
/// Bytes per line of the hex view.
pub const HEX_ROW_BYTES: u64 = 16;

/// The highest line the hex view's window may start at, for `rows` rows:
/// it stops a page short of the end of the address space (kernel memory,
/// never a process's), so that no address the view computes overflows.
pub fn hex_top_limit(rows: u64) -> u64 {
    (u64::MAX - PAGE_SIZE - rows.max(1) * HEX_ROW_BYTES) & !(HEX_ROW_BYTES - 1)
}

/// Who we are looking at, for the header.
#[derive(Clone, Debug, Default)]
pub struct TargetSummary {
    pub pid: u32,
    pub name: String,
    pub cmdline: String,
    /// True when memlive started the process (`memlive run`).
    pub launched: bool,
    /// How page residency is collected (for example "PAGEMAP_SCAN"), or why
    /// it is not available.
    pub residency: String,
    /// How changes to the address space and threads are followed: eBPF
    /// tracing, or polling /proc (and why not eBPF).
    pub events: String,
    /// For a child process followed with `-f`: the process that started
    /// it.
    pub parent: Option<u32>,
    /// The architecture of the machine the process runs on, as Rust names
    /// it ("x86_64"), and its page size in bytes: this machine's, or what
    /// `serve` or the recording says, for the header of recordings.
    pub arch: String,
    pub page_size: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Map,
    Mappings,
    Sites,
    Threads,
    Events,
    Stats,
    /// What glibc's records said at the latest heap walk.
    Malloc,
    Help,
}

impl Tab {
    pub const ALL: [Tab; 8] =
        [Tab::Map, Tab::Mappings, Tab::Sites, Tab::Threads, Tab::Events, Tab::Stats, Tab::Malloc, Tab::Help];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Map => "Map",
            Tab::Mappings => "Mappings",
            Tab::Sites => "Sites",
            Tab::Threads => "Threads",
            Tab::Events => "Events",
            Tab::Stats => "Stats",
            Tab::Malloc => "Malloc",
            Tab::Help => "Help",
        }
    }

    fn index(self) -> usize {
        Tab::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptKind {
    Goto,
    Granularity,
    Search,
    /// The filter of the Events tab (`f` there).
    EventFilter,
}

/// The file name of a path, for messages.
fn short_path(path: &str) -> &str {
    path.rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or(path)
}

/// What `/` looks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Query {
    /// Blocks (and pool blocks) of `lo..=hi` bytes.
    Size { lo: u64, hi: u64 },
    /// Blocks a thread allocated, and its stack.
    Thread(u32),
    /// Places found once and for all, `(address, length, what)` in address
    /// order: the functions and variables `g` found by name.
    Places(Vec<(u64, u64, String)>),
    /// Blocks whose site, and pool blocks whose pool, and mappings whose
    /// name contain this (lowercase).
    Text(String),
}

impl Query {
    /// `size 1K-4K`, `>1M`, `<64`, `tid 1234`, or text.
    pub fn parse(input: &str) -> Result<Query, String> {
        let input = input.trim();
        let size = |s: &str| parse_size(s.trim()).ok_or_else(|| format!("not a size: {s}"));
        let rest = input.strip_prefix("size").map(str::trim).unwrap_or(input);
        if let Some(n) = rest.strip_prefix('>') {
            return Ok(Query::Size { lo: size(n)?.saturating_add(1), hi: u64::MAX });
        }
        if let Some(n) = rest.strip_prefix('<') {
            return Ok(Query::Size { lo: 0, hi: size(n)?.saturating_sub(1) });
        }
        if let Some((a, b)) = rest.split_once('-')
            && let (Ok(lo), Ok(hi)) = (size(a), size(b))
        {
            return Ok(Query::Size { lo, hi });
        }
        if input.starts_with("size") {
            return Ok(Query::Size { lo: size(rest)?, hi: size(rest)? });
        }
        for p in ["tid ", "thread ", "t "] {
            if let Some(n) = input.strip_prefix(p) {
                return n.trim().parse().map(Query::Thread).map_err(|_| format!("not a thread id: {n}"));
            }
        }
        if input.is_empty() {
            return Err("nothing to look for".into());
        }
        Ok(Query::Text(input.to_lowercase()))
    }
}

/// The search of `/`, which `n` and `N` move through.
#[derive(Clone, Debug)]
pub struct Search {
    pub query: Query,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct Prompt {
    pub kind: PromptKind,
    pub input: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Address,
    Size,
    Rss,
    Swap,
}

impl SortKey {
    fn next(self) -> SortKey {
        match self {
            SortKey::Address => SortKey::Size,
            SortKey::Size => SortKey::Rss,
            SortKey::Rss => SortKey::Swap,
            SortKey::Swap => SortKey::Address,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SortKey::Address => "address",
            SortKey::Size => "size",
            SortKey::Rss => "RSS",
            SortKey::Swap => "swap",
        }
    }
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
    /// The exact address the cursor was sent to (`g`, Enter in a list):
    /// while the cursor is on its cell, zooming in goes towards it rather
    /// than to the cell's start.
    pub aim: Option<u64>,
    /// First layout line shown.
    pub top_line: u64,
    /// Granularities to return to with Backspace.
    pub history: Vec<u64>,
    /// Cells per screen line, set by the renderer from the space available.
    pub columns: u64,
    /// Terminal rows available to the grid, set by the renderer.
    pub term_rows: u64,
    /// Layout lines that fit on screen from `top_line` (twice the terminal
    /// rows in dense mode, minus folded gaps).
    pub rows_visible: u64,
    /// Arrange cells along a Hilbert curve instead of left to right.
    pub hilbert: bool,
    /// Half-block mode: two cells per character, stacked vertically.
    pub dense: bool,
    /// Draw a dark contour where one mapping ends and the next begins.
    pub borders: bool,
    /// Shade cells darker the less of them is in RAM (`o`).
    pub shading: bool,
    /// Draw each cell as a bar as high as its mapped share, or in the
    /// allocator's memory its share in live blocks (`f`).
    pub bars: bool,
    /// Unmapped stretches drawn at their size instead of folded (`u`).
    pub true_scale: bool,
    /// Cells changed in the last second drawn brighter, and the outline of
    /// freed memory where nothing lives now (`F`). Off by default: a channel of
    /// its own over the confirmed colors.
    pub flashes: bool,
}

impl Default for GridState {
    fn default() -> Self {
        GridState {
            bytes_per_cell: 16 * 1024,
            fit: true,
            cursor: None,
            aim: None,
            top_line: 0,
            history: Vec::new(),
            columns: 64,
            term_rows: 20,
            rows_visible: 20,
            hilbert: false,
            dense: false,
            borders: true,
            shading: true,
            bars: true,
            true_scale: false,
            flashes: false,
        }
    }
}

/// State of the hex view of memory contents.
#[derive(Clone, Debug)]
pub struct HexState {
    /// Address of the 8-byte word under the hex cursor (8-aligned).
    pub cursor: u64,
    /// Address of the first line shown (16-aligned).
    pub top: u64,
    /// Lines that fit on screen, set by the renderer.
    pub rows: u64,
    /// Addresses to return to after following pointers.
    pub back: Vec<u64>,
}

/// Where the hex view's bytes come from.
#[derive(Clone, Debug, PartialEq)]
pub enum HexSource {
    /// The program, now (or, paused without a recording, still now).
    Present,
    /// A moment of the recording: the contents kept at a mark, taken at `ts`;
    /// the description, without its bytes.
    Captured { ts: u64, capture: Arc<Capture> },
    /// A moment of the recording with no contents kept at or before it
    /// for the lines shown.
    NotCaptured,
}

/// One terminal row of the grid: one layout line, or in dense mode up to two
/// row lines stacked with half blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScreenRow {
    pub first: u64,
    pub second: Option<u64>,
}

/// Which layout lines go on which terminal row, starting at line `top`.
/// In dense mode two consecutive row lines share a terminal row; a folded
/// gap always gets a terminal row of its own, so its label stays readable.
pub fn screen_rows(layout: &Layout, top: u64, term_rows: u64, dense: bool) -> Vec<ScreenRow> {
    let mut out = Vec::with_capacity(term_rows as usize);
    let mut line = top;
    while (out.len() as u64) < term_rows && line < layout.total_lines() {
        let is_row = |l: u64| matches!(layout.line(l), Some(Line::Row { .. }));
        if dense && is_row(line) && is_row(line + 1) {
            out.push(ScreenRow { first: line, second: Some(line + 1) });
            line += 2;
        } else {
            out.push(ScreenRow { first: line, second: None });
            line += 1;
        }
    }
    out
}

/// Where the map drew its cells, for the mouse: the screen position of the
/// first cell of the first row, the width of a cell, and the layout line each
/// screen row shows (in dense mode, the upper of its two).
#[derive(Clone, Debug)]
pub struct GridHits {
    pub x: u16,
    pub y: u16,
    /// The first column right of the cells.
    pub right: u16,
    pub cell_w: u16,
    pub geom: Geometry,
    /// Per screen row from `y`: the base address of the row it shows and
    /// which of the row's lines, or None for a fold.
    pub rows: Vec<Option<(u64, u64)>>,
}

/// Number of layout lines visible from `top` (more than fit when the layout
/// ends early, so that "does everything fit" questions answer yes).
fn lines_fitting(layout: &Layout, top: u64, term_rows: u64, dense: bool) -> u64 {
    if !dense {
        return term_rows;
    }
    let rows = screen_rows(layout, top, term_rows, true);
    let shown = rows.last().map_or(0, |r| r.second.unwrap_or(r.first) + 1 - top);
    if top + shown >= layout.total_lines() { shown + 2 * (term_rows - rows.len() as u64) } else { shown }
}

pub struct App {
    /// The present: every incoming event is applied here, in every mode.
    /// Private, so that drawing code cannot read it by accident: what is
    /// drawn must always come from `view()`.
    live: Model,
    /// Reads the clock events are stamped with, so that the present keeps
    /// moving while the target is quiet and sends no events. Replays and
    /// tests have none: their present is the last event.
    clock: Option<Box<dyn Fn() -> u64>>,
    pub target: TargetSummary,
    pub tab: Tab,
    pub grid: GridState,
    pub color_mode: ColorMode,
    /// The colors given so far to files, sites, threads and arenas.
    pub keyed: std::cell::RefCell<KeyedHues>,
    /// What the legend listed lately, so that it holds still while the
    /// view does.
    pub legend: std::cell::RefCell<LegendMemory>,
    pub truecolor: bool,
    /// What is shown: the present, a frozen copy, or a moment of the recording.
    pub mode: Mode,
    /// Reads the recording (live rewind, or a replayed file).
    pub player: Option<Player>,
    /// The recording being written, if any.
    pub recording: Option<RecordingInfo>,
    /// Where marks set by the user go, so that they are recorded too.
    pub marks_tx: Option<SyncSender<Message>>,
    /// What the interface itself found (children not followed) and has not
    /// sent through `marks_tx` yet, which was full: the interface never
    /// waits for room there (see [`App::report`]).
    outbox: Vec<Event>,
    /// Asks the heap walker for a walk, when this session has one.
    pub walker: Option<SyncSender<WalkBound>>,
    /// Whether the walker can walk the whole heap however long it takes
    /// (`A`): not through serve, whose viewers ask for walks within its budget
    /// only.
    walk_whole: bool,
    /// Asks the collectors to keep the contents of a range at a mark
    /// (`X`), when this session may stop and read the program.
    pub capturer: Option<SyncSender<CaptureRequest>>,
    /// The user's marks asked for and not seen back in the stream yet, so
    /// that marks set in a row get numbers of their own.
    marks_pending: usize,
    /// The biography of an address range shown in the Events tab, while one is
    /// open.
    pub biography: Option<BiographyView>,
    /// Scans the live program for pointers, when this session may stop and read
    /// it.
    pub pointers: Option<Arc<dyn PointerScanner>>,
    /// Finds functions and variables by name in the program's files, for
    /// `g`, when this session can read them.
    pub symbols: Option<Arc<dyn SymbolFinder>>,
    /// The result of a pointer scan shown in the Events tab, while one is
    /// open.
    pub findings: Option<FindingsView>,
    /// The blocks the latest leak scan found unreachable, `(address, birth
    /// time)`, for the Sites tab's leaked column; a block counts as long as
    /// it lives.
    pub leaks: Option<(u64, Vec<(u64, u64)>)>,
    /// The minimap of the whole address space under the inspector, toggled with
    /// `M`.
    pub minimap: bool,
    /// The minimap's image, where the terminal shows images.
    pub minimap_image: crate::graphics::MinimapImage,
    /// The latest search (`/`), which `n` and `N` move through.
    pub search: Option<Search>,
    /// Where a range selection (`v`) started: it reaches from this cell to
    /// the cursor's, both included.
    pub selection: Option<u64>,
    /// Where the map drew its cells, for the mouse.
    pub grid_hits: Option<GridHits>,
    /// The cell a press of the left button went to, while it is held: a
    /// drag from there selects.
    drag_from: Option<u64>,
    /// The address range the map shows, as last drawn.
    pub shown: std::cell::Cell<Option<(u64, u64)>>,
    /// Time of the latest heap walk the status line announced.
    walk_announced: Option<u64>,
    /// True when replaying a file: there is no present to return to.
    pub replay: bool,
    /// Nothing more will arrive: the collectors are gone (`memlive serve`
    /// went away) while the program may still run. A live view then says
    /// so instead of LIVE.
    pub stream_ended: bool,
    pub timeline: Timeline,
    /// The full-screen timeline, while it is open (`t`).
    pub time_view: Option<TimeView>,
    /// While paused, the timeline holds still too (`T`): it stops growing
    /// and stops counting the seconds behind live. Off, it grows to the
    /// present, as by default.
    pub hold_timeline: bool,
    /// The kernel keeps soft-dirty bits, which write heat needs (arm64 kernels
    /// do not); without them `c` skips it.
    write_heat: bool,
    /// The present when the view stopped following it, where a held
    /// timeline ends.
    held_at: Option<u64>,
    /// When several processes share one clock: the latest present among them,
    /// where every one's timeline ends; zero otherwise. A child that exited, or
    /// whose recording ends earlier, still draws the span of the others.
    pub shared_end: u64,
    /// Samples of a replayed recording's model, for its curves, read in a
    /// thread of their own (see [`crate::history::sample_recording`]).
    samples: Option<Receiver<Sample>>,
    pub watch: Option<Watch>,
    /// What changed lately in the model shown, while `grid.flashes` is on.
    pub flashes: Flashes,
    pub prompt: Option<Prompt>,
    status: Option<(String, Instant)>,
    /// The time of the latest wrong free said on the status line.
    error_announced_ns: u64,
    /// Where keyframes go when the recorder keeps no model, and the model when
    /// the session ends, for a recording that is kept.
    keyframes: Option<std::sync::mpsc::Sender<mlv_format::FromViewer>>,
    /// The messages of the session's ledger read so far: opening Help reads
    /// them.
    pub messages_read: u64,
    /// In a replay, the recording's ledger as of its end.
    end_ledger: Option<mlv_core::Ledger>,
    /// The session's ledger when its model was handed over to the
    /// recording, at the end.
    exit_ledger: Option<mlv_core::Ledger>,
    /// Where each message goes as it comes (`--log FILE`).
    log: Option<crate::messages::MessageLog>,
    /// The user quit: the collectors are stopping.
    pub stopping: bool,
    pub mappings_selected: usize,
    pub mappings_sort: SortKey,
    pub threads_selected: usize,
    /// The Threads tab's arenas per thread, and when they were found: they
    /// are found again at most twice a second.
    pub thread_arenas: std::cell::RefCell<Option<(Instant, heapview::ThreadArenas)>>,
    pub sites_selected: usize,
    pub sites_sort: SiteSort,
    /// The arena whose bins the Malloc tab shows.
    pub malloc_selected: usize,
    /// The site of the Sites tab opened into its call paths (`l`), by name.
    pub sites_open: Option<String>,
    /// The block of the cursor's cell whose call stack the inspector shows
    /// (`i` steps through them): the cell's address and the block's index
    /// among [`heapview::cell_blocks`].
    pub picked: Option<(u64, usize)>,
    /// Solo mode: only this site's or thread's blocks are colored.
    pub solo: Option<Solo>,
    /// The baseline of the diff mode.
    pub diff: Option<Baseline>,
    /// Allocation calls per second (allocations plus frees), measured over
    /// the last second of the present: each costs the target a uprobe.
    pub heap_rate: f64,
    rate_sample: Option<(Instant, u64)>,
    /// Lines scrolled up from the newest event; 0 follows new events.
    pub events_scroll: usize,
    /// What the Events tab keeps of its list (`f` there).
    pub events_filter: EventFilter,
    /// First line of the help tab shown.
    pub help_scroll: u16,
    /// The hex view, when open (it replaces the grid on the Map tab).
    pub hex: Option<HexState>,
    /// Access to memory contents, if this session has any.
    pub memory: Option<Box<dyn MemoryReader>>,
    /// Where to tell the residency scanner what is on screen.
    pub focus: Option<Arc<Focus>>,
    /// Which forked children start as a copy of this process's model: those
    /// followed from their fork.
    fork_copies: Option<Box<dyn Fn(u32) -> bool>>,
    /// Copies of the present taken at those forks, by child, until the
    /// child's session takes its own.
    forks: Vec<(u32, Model)>,
    /// This is a child's session, followed from its fork: it started from
    /// its parent's model.
    pub from_fork: bool,
    pub quit: bool,
}

/// An address range's biography, being read from the recording or read.
pub struct BiographyView {
    pub start: u64,
    pub end: u64,
    pub state: BiographyState,
    /// The selected event, an index into the biography's events.
    pub selected: usize,
}

pub enum BiographyState {
    /// Read in a thread of its own; the fraction of the recording read.
    Reading {
        progress: f64,
        from: Receiver<BiographyNews>,
    },
    Done(Biography),
    Failed(String),
}

pub enum BiographyNews {
    Progress(f64),
    Done(Result<Biography, String>),
}

/// A pointer scan: who points into a range, or which blocks nothing points at.
pub struct FindingsView {
    pub what: FindingsKind,
    pub state: FindingsState,
    pub selected: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingsKind {
    WhoPoints { start: u64, end: u64 },
    Leaks,
}

pub enum FindingsState {
    Working(Receiver<Result<Found, String>>),
    Done(Found),
    Failed(String),
}

pub enum Found {
    Pointers(Vec<PointerHit>),
    Leaks(Reachability),
}

impl FindingsView {
    /// Number of lines that can be selected.
    pub fn len(&self) -> usize {
        match &self.state {
            FindingsState::Done(Found::Pointers(p)) => p.len(),
            FindingsState::Done(Found::Leaks(r)) => r.unreachable.len(),
            _ => 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The address the selected line is about.
    pub fn selected_address(&self) -> Option<u64> {
        match &self.state {
            FindingsState::Done(Found::Pointers(p)) => match p.get(self.selected)?.holder {
                mlv_core::pointers::Holder::Memory(at) => Some(at),
                mlv_core::pointers::Holder::Register { .. } => None,
            },
            FindingsState::Done(Found::Leaks(r)) => r.unreachable.get(self.selected).map(|b| b.0),
            _ => None,
        }
    }
}

impl App {
    pub fn new(target: TargetSummary) -> App {
        App {
            live: Model::default(),
            clock: None,
            target,
            tab: Tab::Map,
            grid: GridState::default(),
            color_mode: ColorMode::Kind,
            keyed: Default::default(),
            legend: Default::default(),
            truecolor: detect_truecolor(),
            mode: Mode::Live,
            player: None,
            recording: None,
            marks_tx: None,
            outbox: Vec::new(),
            walker: None,
            walk_whole: false,
            capturer: None,
            marks_pending: 0,
            biography: None,
            pointers: None,
            symbols: None,
            findings: None,
            leaks: None,
            minimap: false,
            minimap_image: Default::default(),
            search: None,
            selection: None,
            grid_hits: None,
            drag_from: None,
            shown: std::cell::Cell::new(None),
            walk_announced: None,
            replay: false,
            stream_ended: false,
            timeline: Timeline::default(),
            time_view: None,
            hold_timeline: false,
            write_heat: true,
            held_at: None,
            shared_end: 0,
            samples: None,
            watch: None,
            flashes: Flashes::default(),
            prompt: None,
            status: None,
            error_announced_ns: 0,
            keyframes: None,
            messages_read: 0,
            end_ledger: None,
            exit_ledger: None,
            log: None,
            stopping: false,
            mappings_selected: 0,
            mappings_sort: SortKey::Address,
            threads_selected: 0,
            thread_arenas: Default::default(),
            sites_selected: 0,
            sites_sort: SiteSort::Live,
            malloc_selected: 0,
            sites_open: None,
            picked: None,
            events_filter: EventFilter::default(),
            solo: None,
            diff: None,
            heap_rate: 0.0,
            rate_sample: None,
            events_scroll: 0,
            help_scroll: 0,
            hex: None,
            memory: None,
            focus: None,
            fork_copies: None,
            forks: Vec::new(),
            from_fork: false,
            quit: false,
        }
    }

    /// Copies the present at each fork of a child that `copies` says
    /// starts as a copy of this process, for the child's session to start from
    /// (see [`App::take_fork`]). The copy is taken right after the fork is
    /// applied: the model is then exactly what the child inherits.
    pub fn with_fork_snapshots(mut self, copies: impl Fn(u32) -> bool + 'static) -> App {
        self.fork_copies = Some(Box::new(copies));
        self
    }

    /// The copy of the present taken when `child` was forked, if one was.
    pub fn take_fork(&mut self, child: u32) -> Option<Model> {
        let i = self.forks.iter().position(|(c, _)| *c == child)?;
        Some(self.forks.swap_remove(i).1)
    }

    /// Starts the present from `model`: a forked child's, which starts with
    /// its parent's memory (see `Model::inherit`), or the state a process
    /// was in when a viewer connected to `memlive serve`. The timeline
    /// starts there, with the memory curves where the model stands.
    pub fn with_model(mut self, model: Model) -> App {
        let ts = model.last_ts_ns();
        self.timeline.start = Some(ts);
        self.timeline.end = ts;
        if model.counters().rss > 0 {
            self.timeline.rss_at(ts, model.counters().rss);
        }
        if model.heap().since_ns.is_some() {
            self.timeline.heap_at(ts, model.heap().total().live_bytes);
        }
        self.live = model;
        self.from_fork = true;
        self
    }

    pub fn with_memory(mut self, memory: Box<dyn MemoryReader>) -> App {
        self.memory = Some(memory);
        self
    }

    pub fn with_focus(mut self, focus: Arc<Focus>) -> App {
        self.focus = Some(focus);
        self
    }

    /// The clock the collectors stamp events with (CLOCK_MONOTONIC).
    /// Each message goes to `log` too, as it comes (`--log FILE`).
    pub fn with_log(mut self, log: crate::messages::MessageLog) -> App {
        self.log = Some(log);
        self
    }

    pub fn with_clock(mut self, clock: impl Fn() -> u64 + 'static) -> App {
        self.clock = Some(Box::new(clock));
        self
    }

    /// The kernel keeps no soft-dirty bits: write heat is not offered.
    pub fn without_write_heat(mut self) -> App {
        self.write_heat = false;
        self
    }

    /// Live rewind: `player` reads the recording that `recording` describes.
    pub fn with_recording(mut self, player: Player, recording: RecordingInfo, marks: SyncSender<Message>) -> App {
        self.player = Some(player);
        self.recording = Some(recording);
        self.marks_tx = Some(marks);
        self
    }

    /// What the search matches in the model shown, `(address, length,
    /// what)`, in address order.
    pub fn matches(&self, query: &Query) -> Vec<(u64, u64, String)> {
        if let Query::Places(places) = query {
            return places.clone();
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
                Query::Places(_) => false,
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
                Query::Places(_) => false,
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
            Query::Size { .. } | Query::Places(_) => {}
        }
        out.sort_by_key(|m| m.0);
        out.dedup_by_key(|m| m.0);
        out
    }

    /// `/`: looks for `input` and goes to the first match at or after the
    /// cursor.
    fn start_search(&mut self, input: &str) {
        match Query::parse(input) {
            Ok(query) => {
                self.search = Some(Search { query, text: input.trim().to_string() });
                self.go_to_match(true, true);
            }
            Err(e) => self.set_status(e),
        }
    }

    /// `n` and `N`: the next or previous match, around the end.
    fn next_match(&mut self, forward: bool) {
        if self.search.is_none() {
            self.set_status("no search yet: / looks for a size (size 1K-4K, >1M), a thread (tid N) or a name");
            return;
        }
        self.go_to_match(forward, false);
    }

    fn go_to_match(&mut self, forward: bool, here_too: bool) {
        let Some(search) = self.search.clone() else { return };
        let hits = self.matches(&search.query);
        if hits.is_empty() {
            self.set_status(format!("nothing matches {}", search.text));
            return;
        }
        // From the word under the hex cursor, or the cursor's cell.
        let (from, step) = match (&self.hex, self.grid.cursor) {
            (Some(h), _) => (h.cursor, 8),
            (None, Some(c)) => (c, self.grid.bytes_per_cell),
            (None, None) => (0, 1),
        };
        let i = if forward {
            let first = if here_too { from } else { from.saturating_add(step) };
            hits.iter().position(|h| h.0 >= first).unwrap_or(0)
        } else {
            hits.iter().rposition(|h| h.0 < from).unwrap_or(hits.len() - 1)
        };
        let (addr, _, what) = hits[i].clone();
        if self.hex.is_some() {
            self.hex_jump(addr, false);
        } else {
            self.jump_to(addr);
        }
        self.set_status(format!(
            "match {} of {} for {}: {addr:#x} {what} (n, N: next, previous)",
            i + 1,
            hits.len(),
            search.text
        ));
    }

    /// `p` and `R` scan the live program for pointers through `scanner`.
    pub fn with_pointer_scanner(mut self, scanner: Arc<dyn PointerScanner>) -> App {
        self.pointers = Some(scanner);
        self
    }

    /// `g` finds functions and variables through `finder`.
    pub fn with_symbols(mut self, finder: Arc<dyn SymbolFinder>) -> App {
        self.symbols = Some(finder);
        self
    }

    /// `W` asks `walker` for a walk of the heap within 1 s, and, with
    /// `whole`, `A` for a walk of the whole heap however long it takes.
    pub fn with_heap_walker(mut self, walker: SyncSender<WalkBound>, whole: bool) -> App {
        self.walker = Some(walker);
        self.walk_whole = whole;
        self
    }

    /// `X` asks `capturer` to keep the contents of a range at a mark.
    pub fn with_capturer(mut self, capturer: SyncSender<CaptureRequest>) -> App {
        self.capturer = Some(capturer);
        self
    }

    /// Without a recording, marks still go into the event stream.
    pub fn with_marks(mut self, marks: SyncSender<Message>) -> App {
        self.marks_tx = Some(marks);
        self
    }

    /// Replays a recorded file, and the view starts at the end, showing the
    /// final state. The timeline is the summary the recorder kept, or else
    /// built from all of the recording's events.
    pub fn replaying(mut self, mut player: Player) -> App {
        let summary = player
            .reader()
            .reopen()
            .ok()
            .and_then(|mut r| r.summary())
            .and_then(|raw| crate::history::timeline_from_summary(&raw));
        let summarized = summary.is_some();
        let mut timeline = summary.unwrap_or_default();
        if !summarized && let Err(e) = player.for_each_event(|e| timeline.observe(e)) {
            self.set_status(format!("reading the recording: {e:#}"));
        }
        if summarized {
            // The heap curve and the threads' rates are in it too.
        } else if player.snapshots_only() {
            // Snapshots only: the time and the memory curve come from the
            // snapshots themselves.
            if let Some((first, last)) = player.time_range() {
                (timeline.start, timeline.end) = (Some(first), last);
            }
            let mut taken = Vec::new();
            if let Err(e) = player.for_each_keyframe(512, |t, m| {
                let heap = m.heap().since_ns.map(|_| m.heap().total().live_bytes);
                taken.push((t, m.counters().rss, heap, Sample::of(m, t)))
            }) {
                self.set_status(format!("reading the recording: {e:#}"));
            }
            for (t, rss, heap, sample) in taken {
                timeline.rss_at(t, rss);
                if let Some(bytes) = heap {
                    timeline.heap_at(t, bytes);
                }
                timeline.add(sample);
            }
            self.set_status("a recording of snapshots: , and . step from one snapshot to the next");
        } else if let Ok(reader) = player.reader().reopen() {
            // The heap curve and the threads' rates need the model over
            // time: another player reads them meanwhile.
            let (tx, rx) = std::sync::mpsc::channel();
            let player = Player::new(reader);
            let start = timeline.start.unwrap_or(0);
            let spawned = std::thread::Builder::new()
                .name("mlv-samples".into())
                .spawn(move || crate::history::sample_recording(player, start, tx));
            if spawned.is_ok() {
                self.samples = Some(rx);
            }
        }
        // Memory contents are never recorded unless asked for: a recording that
        // holds some says so.
        let (held, bytes) = player.contents_held();
        if held > 0 {
            self.set_status(format!(
                "this recording holds memory contents, kept at {held} mark{} ({}): ' goes to the next mark, x shows \
                 them in the hex view",
                if held == 1 { "" } else { "s" },
                format_size(bytes)
            ));
        }
        let end = player.total_events();
        if let Err(e) = player.seek_index(end) {
            self.set_status(format!("reading the recording: {e:#}"));
        }
        self.end_ledger = Some(player.model().ledger().clone());
        self.timeline = timeline;
        self.player = Some(player);
        self.replay = true;
        self.mode = Mode::History { playing: false, speed: 1.0 };
        self
    }

    /// The present, whatever is shown.
    pub fn live(&self) -> &Model {
        &self.live
    }

    /// Applies an event to the present without going through `ingest`
    /// (benchmarks and tests).
    pub fn apply_live(&mut self, event: Event) {
        self.live.apply(event);
    }

    /// The present moment, where the timeline ends. It follows the clock
    /// while the target runs, even when no events arrive, and stops at the
    /// last event once the target has exited (or in a replay).
    pub fn present(&self) -> u64 {
        match &self.clock {
            Some(now) if self.live.exited().is_none() && self.timeline.start.is_some() => now().max(self.timeline.end),
            _ => self.timeline.end,
        }
    }

    /// The present of every process sharing this one's clock: the latest
    /// of their presents (see [`App::shared_end`]), this one's alone
    /// otherwise.
    pub fn shared_present(&self) -> u64 {
        self.present().max(self.shared_end)
    }

    /// Where the timeline ends: the present, or while paused with the
    /// timeline held (`T`), the moment of pausing.
    pub fn timeline_end(&self) -> u64 {
        match self.held_at {
            Some(t) if self.timeline_held() => t,
            _ => self.shared_present(),
        }
    }

    /// The moment shown, for the processes that share this one's clock to
    /// follow (see [`App::follow_moment`]).
    pub fn moment(&self) -> Moment {
        match &self.mode {
            Mode::Live => Moment::Live,
            Mode::Frozen(_) => Moment::Paused,
            Mode::History { .. } => Moment::At(self.playhead()),
        }
    }

    /// Plays as `other` plays, when both show a moment of the past: `P`
    /// during playback goes on playing the next process.
    pub fn adopt_playback(&mut self, other: &App) {
        if let (Mode::History { playing, speed }, Mode::History { playing: p, speed: s }) =
            (&mut self.mode, &other.mode)
        {
            (*playing, *speed) = (*p, *s);
        }
    }

    /// Shows `moment`, which the process shown chose: the present, a pause, or
    /// a moment of the past, which this session's recording shows as it was
    /// then. Nothing is said in the status line: it is the other session's.
    pub fn follow_moment(&mut self, moment: Moment) {
        match moment {
            Moment::Live if !self.replay && !self.following() => {
                self.mode = Mode::Live;
                self.held_at = None;
            }
            Moment::Paused if self.following() => {
                self.held_at = Some(self.shared_present());
                self.mode = Mode::Frozen(Box::new(self.live.clone()));
            }
            // A session without a recording has no past to show.
            Moment::At(t) if self.player.is_some() && self.enter_history() => {
                if let Mode::History { playing, .. } = &mut self.mode {
                    *playing = false;
                }
                if self.playhead() != t {
                    self.seek(|p| p.seek_time(t));
                }
            }
            _ => {}
        }
    }

    /// Whether the timeline holds still: paused, with `T` on.
    pub fn timeline_held(&self) -> bool {
        self.hold_timeline && !self.following() && self.held_at.is_some()
    }

    /// The model being shown.
    pub fn view(&self) -> &Model {
        match &self.mode {
            Mode::Live => &self.live,
            Mode::Frozen(m) => m,
            Mode::History { .. } => self.player.as_ref().map_or(&self.live, |p| p.model()),
        }
    }

    pub fn following(&self) -> bool {
        matches!(self.mode, Mode::Live)
    }

    /// Time the view stands at. Following the present, that is the present
    /// of every process sharing the clock, also for one that has exited.
    pub fn playhead(&self) -> u64 {
        match &self.mode {
            Mode::History { .. } => self.player.as_ref().map_or(0, |p| p.playhead()),
            Mode::Live => self.shared_present(),
            Mode::Frozen(m) => m.last_ts_ns(),
        }
    }

    // ----- incoming data -------------------------------------------------

    /// Makes the recording's keyframes from this session's model, for a
    /// recorder that keeps none.
    pub fn with_keyframes(mut self, tx: std::sync::mpsc::Sender<mlv_format::FromViewer>) -> App {
        self.keyframes = Some(tx);
        self
    }

    /// The session ends. A recording that is kept and whose keyframes this
    /// interface makes goes on after it, until the collectors stop: its
    /// recorder is told, passes nothing more on, and waits for
    /// [`App::hand_over`]. True if there is one to hand over to.
    pub fn leave(&mut self) -> bool {
        let kept = self.recording.as_ref().is_some_and(|r| r.kept);
        kept && self.keyframes.as_ref().is_some_and(|tx| tx.send(mlv_format::FromViewer::Leaving).is_ok())
    }

    /// After [`App::leave`]: applies what the recorder passed on, to the end
    /// of `stream`, answering the keyframe requests in it, then hands the
    /// model and the timeline over to the recorder, whose writer goes on
    /// with them. The session shows nothing after.
    pub fn hand_over(&mut self, stream: &Receiver<Message>) {
        while let Ok(msg) = stream.recv() {
            self.ingest(msg);
        }
        let Some(tx) = self.keyframes.take() else { return };
        let mut timeline = std::mem::take(&mut self.timeline);
        // Not the recording's: marks kept for this session only, which are
        // no events, and the origin of a clock shared with other processes,
        // which a replay sets for itself.
        timeline.marks.retain(|m| !m.session);
        timeline.origin = None;
        self.exit_ledger = Some(self.live.ledger().clone());
        let model = Box::new(std::mem::take(&mut self.live));
        let _ = tx.send(mlv_format::FromViewer::Model(model, crate::history::summarizer_from(timeline)));
    }

    pub fn ingest(&mut self, msg: Message) {
        match msg {
            Message::KeyframeWanted(_) => {
                if let Some(tx) = &self.keyframes
                    && let Ok(raw) = mlv_format::codec::encode_model(&self.live)
                {
                    let keyframe = mlv_format::OutsideKeyframe {
                        raw,
                        applied: self.live.events_applied(),
                        ts: self.live.last_ts_ns(),
                        blocks: self.live.heap().len() as u64,
                        frames: self.live.heap().stack_frames(),
                    };
                    let _ = tx.send(mlv_format::FromViewer::Keyframe(keyframe));
                }
            }
            Message::Events(events) => {
                for e in events {
                    self.timeline.observe(&e);
                    // A fork reported for the first time, of a child that
                    // starts as a copy of this process.
                    let fork = match &e.body {
                        Body::Fork { child, .. }
                            if self.fork_copies.as_ref().is_some_and(|copies| copies(*child))
                                && !self.live.children().iter().any(|c| c.pid == *child) =>
                        {
                            Some(*child)
                        }
                        _ => None,
                    };
                    if self.grid.flashes && self.following() {
                        self.flashes.observe(&self.live, &e);
                    }
                    let said = self.message_of(&e);
                    self.live.apply_ref(&e);
                    // What the model draws from a heap walk, the parts it
                    // left out, is said as the warnings that come as
                    // events are.
                    let drawn = match &e.body {
                        Body::HeapWalk(walk) => walk
                            .left_out()
                            .map(|t| format!("warning: {}: {t}", mlv_core::Collector::Walker.describe()))
                            .collect(),
                        _ => Vec::new(),
                    };
                    for text in said.into_iter().chain(drawn) {
                        if let Some(log) = &self.log {
                            log.write(&e, self.target.pid, &self.target.name, &text);
                        }
                        self.set_status(text);
                    }
                    if let Some(child) = fork {
                        self.forks.push((child, self.live.inherit(child, e.tid, e.ts_ns)));
                    }
                    match &e.body {
                        Body::Mark { .. } if e.src == mlv_core::Source::Launcher => {
                            self.marks_pending = self.marks_pending.saturating_sub(1)
                        }
                        // A mark serve could not set, or whose contents
                        // were not kept, kept as a warning.
                        Body::Warning { text, .. }
                            if text.starts_with(mlv_core::MARK_NOT_SET)
                                || text.starts_with(mlv_core::contents::NOT_KEPT) =>
                        {
                            self.marks_pending = self.marks_pending.saturating_sub(1)
                        }
                        Body::Contents(c) => self.announce_capture(c),
                        _ => {}
                    }
                    let heap = self.live.heap();
                    if heap.since_ns.is_some() {
                        self.timeline.heap_at(e.ts_ns, heap.total().live_bytes);
                    }
                    if e.ts_ns >= self.timeline.next_sample_ns {
                        self.timeline.add(Sample::of(&self.live, e.ts_ns));
                    }
                    // While following the present, a change to the watched
                    // cell is announced; playback of the past stops on it
                    // instead (see `tick`).
                    if self.following()
                        && let Some(w) = self.watch.as_mut()
                        && w.check(&self.live, &e)
                    {
                        let msg = format!("watched cell changed: {}", describe(&e));
                        self.set_status(msg);
                    }
                }
                self.announce_errors();
            }
            Message::Warning(w) => {
                // A mark asked for with `X`, or one serve could not take,
                // that will not come.
                if w.starts_with(mlv_core::contents::NOT_KEPT) || w.starts_with(mlv_core::MARK_NOT_SET) {
                    self.marks_pending = self.marks_pending.saturating_sub(1);
                }
                self.set_status(format!("warning: {w}"));
            }
        }
        self.announce_walk();
    }

    /// Says what a capture of memory contents kept.
    fn announce_capture(&mut self, c: &Capture) {
        let ([copied, not_in_ram, swapped, unreadable], unmapped) = c.bytes_by_state();
        let mut text = format!(
            "{}: kept {} of the contents of {:#x}-{:#x}; threads stopped {:.1} ms",
            c.label,
            format_size(copied),
            c.start,
            c.end,
            c.stopped_ns as f64 / 1e6
        );
        for (bytes, what) in
            [(not_in_ram, "not in RAM"), (swapped, "swapped out"), (unreadable, "unreadable"), (unmapped, "not mapped")]
        {
            if bytes > 0 {
                text.push_str(&format!("; {} {what}, not read", format_size(bytes)));
            }
        }
        self.set_status(text);
    }

    /// `X`: keeps the contents of a range in the recording, at a new mark: the
    /// selection, else the lines on screen in the hex view, else the cursor's
    /// cell. The collectors stop the program's threads for the copy and send it
    /// back with the mark.
    fn capture_contents(&mut self) {
        if self.replay {
            self.set_status("contents are kept from a running program: not in a replay");
            return;
        }
        if !self.following() {
            self.set_status("contents are kept from the present only: $ returns to live");
            return;
        }
        if self.refused_at_end("there are no contents to keep any more") {
            return;
        }
        if self.capturer.is_none() {
            self.set_status(
                "this session cannot keep memory contents: it needs root, or a program started with `memlive run`",
            );
            return;
        }
        if self.recording.is_none() {
            self.set_status("nothing records this session (--no-dvr): contents are kept only in a recording");
            return;
        }
        let (start, end) = match (self.selected_range().filter(|_| self.hex.is_none()), &self.hex, self.grid.cursor) {
            (Some(range), _, _) => range,
            (None, Some(h), _) => (h.top, h.top + h.rows.max(1) * HEX_ROW_BYTES),
            (None, None, Some(c)) => (c, c.saturating_add(self.grid.bytes_per_cell)),
            (None, None, None) => return,
        };
        let (start, end) = (start - start % PAGE_SIZE, end.next_multiple_of(PAGE_SIZE));
        if self.live.overlapping(start, end).next().is_none() {
            self.set_status(format!("nothing is mapped in {start:#x}-{end:#x}: no contents to keep"));
            return;
        }
        // Refused before the program is stopped for it, as far as the scans
        // tell; the copy checks again.
        let in_ram = self.live.residency().counts(start, end).present * PAGE_SIZE;
        if in_ram > MAX_CAPTURE_BYTES {
            self.set_status(format!(
                "{} of {start:#x}-{end:#x} is in RAM, more than the {} one capture keeps: select less (v)",
                format_size(in_ram),
                format_size(MAX_CAPTURE_BYTES)
            ));
            return;
        }
        let label: Arc<str> = format!("mark {}", self.timeline.own_marks() + self.marks_pending + 1).into();
        let request = CaptureRequest { start, end, label: label.clone() };
        let sent = self.capturer.as_ref().map(|tx| tx.try_send(request));
        match sent {
            Some(Ok(())) => {
                self.marks_pending += 1;
                self.set_status(format!(
                    "{label}: keeping the contents of {start:#x}-{end:#x} (the program's threads stop for a moment)…"
                ));
            }
            _ => self.set_status("still keeping the contents asked for before: X again in a moment"),
        }
    }

    /// Says what the latest heap walk found, once.
    fn announce_walk(&mut self) {
        let Some(w) = self.live.heap().last_walk else { return };
        if self.walk_announced == Some(w.ts_ns) {
            return;
        }
        self.walk_announced = Some(w.ts_ns);
        let blocks = |n: u64| if n == 1 { "1 block".to_string() } else { format!("{n} blocks") };
        let mut text = format!(
            "heap walk: {} chunks, {} from before tracing found, {} chunks free in threads' caches; \
             threads stopped {:.1} ms",
            w.chunks,
            blocks(w.found),
            w.tcache_chunks,
            w.stopped_ns as f64 / 1e6
        );
        if w.stale > 0 {
            text.push_str(&format!("; {} that tracing thought live were free", blocks(w.stale)));
        }
        if w.unguarded > 0 {
            text.push_str(&format!(
                "; {} it found left unknown: it came after more frees than are remembered",
                blocks(w.unguarded)
            ));
        }
        // Which part it left out, and why: the first named, and how many more
        // Help's messages list.
        let skipped = self.live.heap().malloc.as_ref().map_or(&[][..], |r| &r.skipped[..]);
        if let Some(first) = skipped.first() {
            text.push_str(&format!("; {first}"));
            if skipped.len() > 1 {
                text.push_str(&format!(" (and {} more parts: see Help)", skipped.len() - 1));
            }
            if self.walk_whole && skipped.iter().any(|s| s.contains(DOES_NOT_FIT)) {
                text.push_str(" · A walks the whole heap, the program stopped for as long as that takes");
            }
        }
        self.set_status(text);
    }

    /// Once the program has ended, its pid may name another process, which the
    /// collectors that stop and read the program by its pid would stop and read
    /// in its place: what asks them is refused, saying `why`. True if it was.
    fn refused_at_end(&mut self, why: &str) -> bool {
        if self.live.exited().is_none() {
            return false;
        }
        self.set_status(format!("the program has ended: {why}"));
        true
    }

    /// `W`: walks the heap now, within 1 s; `A`: walks it whole, however long
    /// the program then stands still.
    fn request_walk(&mut self, bound: WalkBound) {
        if self.replay {
            self.set_status("a heap walk reads the running program: not possible in a replay");
            return;
        }
        if self.refused_at_end("there is no heap to walk any more") {
            return;
        }
        if bound == WalkBound::Whole && self.walker.is_some() && !self.walk_whole {
            self.set_status(
                "a walk of the whole heap is not possible through serve, which walks within 1 s for its viewers (W)",
            );
            return;
        }
        match &self.walker {
            None => self.set_status(
                "no heap walker in this session: it needs root, or a program started with `memlive run`, and glibc",
            ),
            Some(tx) => match tx.try_send(bound) {
                Ok(()) if bound == WalkBound::Whole => self.set_status(
                    "walking the whole heap: the program's threads stand still until it is done, however long that \
                     takes…",
                ),
                Ok(()) => self.set_status("walking the heap (the program's threads stop for 1 s at most)…"),
                Err(_) => self.set_status("a heap walk is already under way"),
            },
        }
    }

    // ----- time ----------------------------------------------------------

    /// Leaves the present for the latest recorded moment, paused.
    fn enter_history(&mut self) -> bool {
        if !matches!(self.mode, Mode::Live) {
            return true;
        }
        let Some(player) = self.player.as_mut() else {
            self.set_status("no recording in this session: start without --no-dvr to move through time");
            return false;
        };
        player.refresh();
        let end = player.total_events();
        // Every recorded event, then the moment of pausing itself: a quiet
        // target may have sent nothing for seconds, and the view is then
        // still exactly the present, not seconds behind it.
        let now = match &self.clock {
            Some(now) if self.live.exited().is_none() => now(),
            _ => 0,
        };
        if let Err(e) = player.seek_index(end).and_then(|_| player.seek_time(now.max(player.playhead()))) {
            self.set_status(format!("reading the recording: {e:#}"));
            return false;
        }
        // The hex view read the live process, which no longer matches: it
        // stays open only on contents kept at a mark.
        if self.hex.as_ref().is_some_and(|h| player.model().capture_covering(h.cursor).is_none()) {
            self.hex = None;
        }
        self.held_at = Some(self.shared_present());
        self.mode = Mode::History { playing: false, speed: 1.0 };
        true
    }

    fn go_live(&mut self) {
        if self.replay {
            // The end of every recording sharing the clock: this one's
            // final state once it ended.
            let end = self.shared_end;
            self.seek(|p| {
                let last = p.total_events();
                p.seek_index(last)?;
                if end > p.playhead() { p.seek_time(end) } else { Ok(()) }
            });
            self.set_status(if end > 0 { "end of the recordings" } else { "end of the recording" });
        } else {
            self.mode = Mode::Live;
            self.held_at = None;
            self.set_status("following the present again");
        }
    }

    fn go_start(&mut self) {
        if self.enter_history() {
            self.seek(|p| p.seek_index(0));
            self.say_if_forgotten(0);
        }
    }

    /// After a seek towards `t`: if the rewind buffer no longer goes back
    /// that far, says so (it keeps its latest part once it reached its
    /// size limit).
    fn say_if_forgotten(&mut self, t: u64) {
        let Some(from) = self.player.as_ref().filter(|p| p.earliest_index() > 0).and_then(|p| p.time_range()) else {
            return;
        };
        if t < from.0 {
            let text = format!(
                "the rewind buffer keeps its latest part only: +{:.1}s is the earliest moment it holds",
                self.timeline.rel(from.0)
            );
            self.set_status(text);
        }
    }

    /// Runs a player operation, on the recording as it is now, and reports
    /// errors. Returns whether the moment shown was no longer in it (the
    /// rewind buffer keeps its latest part once it reached its size limit),
    /// so that the operation went on from the earliest moment it holds.
    fn seek(&mut self, f: impl FnOnce(&mut Player) -> anyhow::Result<()>) -> bool {
        let Some(p) = self.player.as_mut() else { return false };
        // The moment shown jumps: what changed before it is not known.
        self.flashes.clear();
        p.refresh();
        let forgotten = p.position() < p.earliest_index();
        if let Err(e) = f(p) {
            self.set_status(format!("reading the recording: {e:#}"));
        }
        forgotten
    }

    fn toggle_pause(&mut self) {
        match &mut self.mode {
            Mode::Live if self.player.is_some() => {
                self.enter_history();
                self.set_status(
                    "paused: collection and recording continue; space plays, $ returns to live, T holds the timeline \
                     still too",
                );
            }
            Mode::Live => {
                self.held_at = Some(self.shared_present());
                self.mode = Mode::Frozen(Box::new(self.live.clone()));
                self.set_status(
                    "paused: display frozen, data still collected (no recording, so no rewind); T holds the timeline \
                     still too",
                );
            }
            Mode::Frozen(_) => {
                self.mode = Mode::Live;
                self.held_at = None;
            }
            Mode::History { playing, speed } => {
                *playing = !*playing;
                let text = if *playing { format!("playing at ×{speed}") } else { "paused".to_string() };
                self.set_status(text);
            }
        }
    }

    fn step(&mut self, forward: bool) {
        if !self.enter_history() {
            return;
        }
        if let Mode::History { playing, .. } = &mut self.mode {
            *playing = false;
        }
        let jumped = self.seek(|p| if forward { p.step_forward().map(|_| ()) } else { p.step_back().map(|_| ()) });
        let pos = self.player.as_ref().map_or(0, |p| p.position());
        let last = self.view().event_log().back().map(describe).unwrap_or_default();
        let note = if jumped {
            " (the moment shown was no longer in the rewind buffer, which keeps its latest part: this is its earliest)"
        } else {
            ""
        };
        self.set_status(format!("event {pos}: {last}{note}"));
    }

    fn scrub(&mut self, seconds: f64) {
        if !self.enter_history() {
            return;
        }
        let t = self.playhead().saturating_add_signed((seconds * 1e9) as i64);
        self.seek(|p| p.seek_time(t));
        self.say_if_forgotten(t);
    }

    fn change_speed(&mut self, factor: f64) {
        if let Mode::History { speed, .. } = &mut self.mode {
            *speed = (*speed * factor).clamp(0.125, 64.0);
            let text = format!("playback speed ×{speed}");
            self.set_status(text);
        } else {
            self.set_status("speed applies to playback: pause first (space)");
        }
    }

    /// Puts `body`, something the interface itself found (a child not
    /// followed), into the session's stream, so that the recording keeps it as
    /// it keeps marks; without a stream, into the model shown.
    pub fn report(&mut self, body: Body) {
        let ev = Event::new(self.live.last_ts_ns(), mlv_core::Source::Launcher, body);
        if self.marks_tx.is_none() {
            self.live.apply(ev);
            return;
        }
        self.outbox.push(ev);
        self.flush_outbox();
    }

    /// Sends what [`App::report`] keeps, if there is room now.
    fn flush_outbox(&mut self) {
        if self.outbox.is_empty() {
            return;
        }
        let Some(tx) = &self.marks_tx else { return };
        match tx.try_send(Message::Events(std::mem::take(&mut self.outbox))) {
            Ok(()) => {}
            Err(std::sync::mpsc::TrySendError::Full(Message::Events(events))) => self.outbox = events,
            // The collectors are gone: nothing will be recorded any more.
            Err(_) => {}
        }
    }

    fn set_mark(&mut self) {
        // Numbered among the user's own marks: the program's (MLV_MARK) can
        // be many.
        let n = self.timeline.own_marks() + self.marks_pending + 1;
        let label: Arc<str> = format!("mark {n}").into();
        if self.following()
            && let Some(tx) = &self.marks_tx
        {
            // The mark travels through the event stream, so it is recorded.
            let ev =
                Event::new(self.live.last_ts_ns(), mlv_core::Source::Launcher, Body::Mark { label: label.clone() });
            // Never wait here: the interface is the last stage of the
            // pipeline this sends into, so waiting for room could wait for
            // itself.
            match tx.try_send(Message::Events(vec![ev])) {
                Ok(()) => {
                    self.marks_pending += 1;
                    self.set_status(format!("{label} set"))
                }
                Err(_) => self.set_status("busy catching up with the program: set the mark again in a moment"),
            }
        } else {
            let t = self.playhead();
            self.timeline.marks.push(Mark { t, label: label.clone(), own: true, session: true });
            self.set_status(format!("{label} set at +{:.1}s (kept for this session only)", self.timeline.rel(t)));
        }
    }

    fn jump_to_next_mark(&mut self) {
        let Some((t, what)) = self.timeline.next_mark(self.playhead()) else {
            self.set_status("no marks yet: m sets one");
            return;
        };
        if self.enter_history() {
            self.seek(|p| p.seek_time(t));
            let kept = self.view().captures().iter().find(|(at, _)| *at == t).map(|(_, c)| {
                format!(", with the contents of {:#x}-{:#x} it kept (x at the cursor shows them)", c.start, c.end)
            });
            self.set_status(format!("{what} at +{:.1}s{}", self.timeline.rel(t), kept.unwrap_or_default()));
        }
    }

    /// Keys of the full-screen timeline (`t`). Returns false for those it
    /// leaves to the rest: quitting, switching tabs (which closes it) and
    /// playback, which moves the playhead the cursor follows.
    fn handle_time_view_key(&mut self, key: KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('t') | KeyCode::Esc => {
                self.time_view = None;
                self.status = None;
                return true;
            }
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Char('1'..='8' | '?') => {
                self.time_view = None;
                return false;
            }
            KeyCode::Char('q' | ' ' | ',' | '.' | '<' | '>' | '(' | ')' | '^' | '$' | 'm' | 'w' | 'T') => {
                // Playback moves the playhead: the cursor goes back to it.
                if let Some(v) = self.time_view.as_mut() {
                    v.cursor = None;
                }
                return false;
            }
            KeyCode::Char('c') if ctrl => return false,
            _ => {}
        }
        let Some(start) = self.timeline.first() else {
            self.set_status("nothing recorded yet");
            return true;
        };
        let (present, playhead) = (self.timeline_end(), self.playhead());
        let Some(view) = self.time_view.as_mut() else { return false };
        let cursor = view.cursor_at(playhead, start, present);
        match key.code {
            KeyCode::Left | KeyCode::Char('h') => view.move_cursor(-1, playhead, start, present),
            KeyCode::Right | KeyCode::Char('l') => view.move_cursor(1, playhead, start, present),
            KeyCode::Char('H') => view.move_cursor(-BIG_STEP, playhead, start, present),
            KeyCode::Char('L') => view.move_cursor(BIG_STEP, playhead, start, present),
            KeyCode::Home => view.set_cursor(start, start, present),
            KeyCode::End => view.set_cursor(present, start, present),
            KeyCode::Char('+' | '=') => view.zoom(true, playhead, start, present),
            KeyCode::Char('-') => view.zoom(false, playhead, start, present),
            KeyCode::Char('0') => view.fit(),
            KeyCode::Char('a') => {
                view.fitted = !view.fitted;
                let text = if view.fitted {
                    "each curve scaled from its lowest value in view to its highest (a: from zero)"
                } else {
                    "each curve scaled from zero to its highest value in view"
                };
                self.set_status(text);
            }
            KeyCode::Char('\'' | '"') => {
                let found = if key.code == KeyCode::Char('"') {
                    self.timeline.previous_mark(cursor)
                } else {
                    self.timeline.next_mark(cursor)
                };
                match found {
                    Some((t, what)) => {
                        view.set_cursor(t, start, present);
                        let text = format!("{what} at +{:.3}s: Enter shows that moment", self.timeline.rel(t));
                        self.set_status(text);
                    }
                    None => self.set_status("no marks yet: m sets one"),
                }
            }
            KeyCode::Enter if view.cursor.is_none() => {
                self.set_status("the cursor is at the moment shown: h l move it, Enter then shows its moment")
            }
            KeyCode::Enter => self.go_to_time(cursor),
            _ => {
                self.set_status("in the timeline: h l move, + - zoom, Enter shows the cursor's moment; t or Esc closes")
            }
        }
        true
    }

    /// Shows the moment `t`, paused: Enter in the full-screen timeline.
    fn go_to_time(&mut self, t: u64) {
        if !self.enter_history() {
            return;
        }
        if let Mode::History { playing, .. } = &mut self.mode {
            *playing = false;
        }
        self.seek(|p| p.seek_time(t));
        if let Some(v) = self.time_view.as_mut() {
            v.cursor = None;
        }
        self.set_status(format!("showing +{:.3}s, paused: space plays, $ returns to live", self.timeline.rel(t)));
        self.say_if_forgotten(t);
    }

    fn toggle_watch(&mut self) {
        if self.watch.take().is_some() {
            self.set_status("watch removed");
            return;
        }
        let Some(cursor) = self.grid.cursor else { return };
        let len = self.grid.bytes_per_cell;
        self.watch = Some(Watch::new(self.view(), cursor, len));
        self.set_status(format!("watching {cursor:#x} ({}): playback stops when it changes", format_size(len)));
    }

    /// Advances playback by `elapsed` wall time. Returns true if the view
    /// changed and needs drawing.
    pub fn tick(&mut self, elapsed: Duration) -> bool {
        self.flush_outbox();
        let read = self.poll_biography() | self.poll_findings() | self.poll_samples();
        // A wrong free settles with time even when no event follows it, as
        // when glibc ends the program on a double free.
        self.announce_errors();
        self.tick_playback(elapsed) || read
    }

    /// The moment wrong frees are settled at: the present while the process
    /// lives, which goes on with the clock when it stops reporting; once it has
    /// exited, or at the end of a replay, no free can be taken back any more,
    /// so all are.
    pub fn errors_now(&self) -> u64 {
        match &self.mode {
            Mode::Live if self.live.exited().is_some() => u64::MAX,
            Mode::Live => self.present(),
            Mode::History { .. } if self.playhead() >= self.timeline.end => u64::MAX,
            Mode::History { .. } => self.playhead(),
            Mode::Frozen(m) => m.last_ts_ns(),
        }
    }

    /// Takes the samples a replay's sampler sent; true if any.
    fn poll_samples(&mut self) -> bool {
        let Some(rx) = &self.samples else { return false };
        let mut any = false;
        loop {
            match rx.try_recv() {
                Ok(sample) => {
                    self.timeline.add(sample);
                    any = true;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.samples = None;
                    break;
                }
            }
        }
        any
    }

    /// Takes the result of a pointer scan, once it is there.
    fn poll_findings(&mut self) -> bool {
        let Some(view) = self.findings.as_mut() else { return false };
        let FindingsState::Working(rx) = &view.state else { return false };
        let Ok(result) = rx.try_recv() else { return false };
        if let Ok(Found::Leaks(r)) = &result {
            let heap = self.live.heap();
            let blocks =
                r.unreachable.iter().filter_map(|&(a, _)| heap.at(a).map(|(at, al)| (at, al.born_ns))).collect();
            self.leaks = Some((self.live.last_ts_ns(), blocks));
        }
        view.state = match result {
            Ok(found) => FindingsState::Done(found),
            Err(e) => FindingsState::Failed(e),
        };
        true
    }

    /// Starts a pointer scan in a thread of its own; the result shows in
    /// the Events tab.
    fn scan_pointers(&mut self, what: FindingsKind) {
        if self.replay || !self.following() {
            self.set_status("pointer scans read the running program: go back to live ($) first");
            return;
        }
        if self.refused_at_end("its memory can no longer be scanned for pointers") {
            return;
        }
        let Some(scanner) = self.pointers.clone() else {
            self.set_status(
                "no pointer scans in this session: they need root, or a program started with `memlive run`",
            );
            return;
        };
        let blocks: Vec<(u64, u64)> = self.live.heap().allocations().map(|(a, al)| (a, a + al.size.max(1))).collect();
        if what == FindingsKind::Leaks {
            if blocks.is_empty() {
                self.set_status("no live blocks known: a leak scan needs traced allocations or a heap walk (W)");
                return;
            }
            if !self.live.heap().all_known() && self.live.heap().last_walk.is_none() {
                self.set_status("blocks from before tracing are unknown: walk the heap (W) first for a complete scan");
            }
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new().name("mlv-pointers".into()).spawn(move || {
            let result = match what {
                FindingsKind::WhoPoints { start, end } => scanner.who_points(start, end, 1000).map(Found::Pointers),
                FindingsKind::Leaks => scanner.reachability(&blocks).map(Found::Leaks),
            };
            let _ = tx.send(result);
        });
        if let Err(e) = spawned {
            self.set_status(format!("cannot scan: {e}"));
            return;
        }
        self.biography = None;
        self.findings = Some(FindingsView { what, state: FindingsState::Working(rx), selected: 0 });
        self.tab = Tab::Events;
    }

    /// `p`: who points at the block under the hex cursor (or its line), or
    /// into the cursor's cell.
    fn who_points_here(&mut self) {
        if let Some((start, end)) = self.selected_range().filter(|_| self.hex.is_none()) {
            self.scan_pointers(FindingsKind::WhoPoints { start, end });
            return;
        }
        let (start, end) = match (&self.hex, self.grid.cursor) {
            (Some(hex), _) => match self.view().heap().at(hex.cursor) {
                Some((a, al)) => (a, a + al.size.max(1)),
                None => (hex.cursor & !(HEX_ROW_BYTES - 1), (hex.cursor & !(HEX_ROW_BYTES - 1)) + HEX_ROW_BYTES),
            },
            (None, Some(cell)) => (cell, cell.saturating_add(self.grid.bytes_per_cell)),
            (None, None) => return,
        };
        self.scan_pointers(FindingsKind::WhoPoints { start, end });
    }

    /// Enter on a finding: the map, and the hex view where memory can be
    /// read, at its address.
    fn show_finding(&mut self) {
        let Some(addr) = self.findings.as_ref().and_then(|f| f.selected_address()) else { return };
        self.jump_to(addr);
        if self.memory.is_some() && self.following() {
            self.open_hex();
            self.hex_jump(addr, false);
        }
        self.set_status(format!("{addr:#x} (5 returns to the findings)"));
    }

    /// Takes what the thread reading a biography has sent; true if anything.
    fn poll_biography(&mut self) -> bool {
        let Some(BiographyView { state: BiographyState::Reading { progress, from }, .. }) = self.biography.as_mut()
        else {
            return false;
        };
        let mut news = false;
        let mut done = None;
        while let Ok(m) = from.try_recv() {
            news = true;
            match m {
                BiographyNews::Progress(p) => *progress = p,
                BiographyNews::Done(r) => done = Some(r),
            }
        }
        if let Some(r) = done
            && let Some(view) = self.biography.as_mut()
        {
            view.state = match r {
                Ok(b) => {
                    // The newest event; drawing keeps it within what the
                    // filter shows.
                    view.selected = usize::MAX;
                    BiographyState::Done(b)
                }
                Err(e) => BiographyState::Failed(e),
            };
        }
        news
    }

    /// `B`: reads the biography of the cursor's cell from the recording; in
    /// the hex view, of the block under the hex cursor, or of its line of 16
    /// bytes if no block is there.
    fn open_biography(&mut self) {
        if let Some((start, end)) = self.selected_range().filter(|_| self.hex.is_none()) {
            self.open_biography_of(start, end);
            return;
        }
        let (start, end) = match (&self.hex, self.grid.cursor) {
            (Some(hex), _) => match self.view().heap().at(hex.cursor) {
                Some((a, al)) => (a, a + al.size.max(1)),
                None => (hex.cursor & !(HEX_ROW_BYTES - 1), (hex.cursor & !(HEX_ROW_BYTES - 1)) + HEX_ROW_BYTES),
            },
            (None, Some(cell)) => (cell, cell.saturating_add(self.grid.bytes_per_cell)),
            (None, None) => return,
        };
        self.open_biography_of(start, end);
    }

    /// Reads the biography of `[start, end)` from the recording, in a
    /// thread of its own, into the Events tab.
    fn open_biography_of(&mut self, start: u64, end: u64) {
        let Some(player) = &self.player else {
            self.set_status("no recording in this session (--no-dvr): an address's biography is read from it");
            return;
        };
        let mut reader = match player.reader().reopen() {
            Ok(r) => r,
            Err(e) => {
                self.set_status(format!("reading the recording: {e:#}"));
                return;
            }
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new().name("mlv-biography".into()).spawn(move || {
            let result = biography::scan(&mut reader, start, end, |p| tx.send(BiographyNews::Progress(p)).is_ok());
            let _ = tx.send(BiographyNews::Done(result.map_err(|e| format!("{e:#}"))));
        });
        if let Err(e) = spawned {
            self.set_status(format!("cannot read the biography: {e}"));
            return;
        }
        self.findings = None;
        self.biography =
            Some(BiographyView { start, end, state: BiographyState::Reading { progress: 0.0, from: rx }, selected: 0 });
        self.tab = Tab::Events;
    }

    /// Enter on a biography line: the view moves to just after that event.
    fn show_biography_moment(&mut self) {
        let shown = self.biography_shown();
        let Some(BiographyView { state: BiographyState::Done(b), selected, .. }) = &self.biography else { return };
        let Some((index, e)) = shown.get(*selected).and_then(|&i| b.events.get(i)).cloned() else { return };
        if !self.enter_history() {
            return;
        }
        let Some(player) = self.player.as_mut() else { return };
        match player.seek_index(index + 1) {
            Ok(()) => {
                self.mode = Mode::History { playing: false, speed: 1.0 };
                self.tab = Tab::Map;
                let t = self.timeline.rel(e.ts_ns);
                self.set_status(format!("at +{t:.3}s, just after: {} (5 returns to the biography)", describe(&e)));
            }
            Err(err) => self.set_status(format!("reading the recording: {err:#}")),
        }
    }

    fn tick_playback(&mut self, elapsed: Duration) -> bool {
        let Mode::History { playing: true, speed } = self.mode else { return false };
        let Some(player) = self.player.as_mut() else { return false };
        player.refresh();
        let target = player.playhead().saturating_add((elapsed.as_secs_f64() * speed * 1e9) as u64);
        let mut watch = self.watch.take();
        let mut hit = None;
        let mut flashes = self.grid.flashes.then_some(&mut self.flashes);
        let before = |model: &Model, e: &Event| {
            if let Some(f) = flashes.as_mut() {
                f.observe(model, e);
            }
        };
        let result = player.advance_to_with(target, before, |model, e| {
            if let Some(w) = watch.as_mut()
                && w.check(model, e)
            {
                hit = Some(describe(e));
                return true;
            }
            false
        });
        self.watch = watch;
        let at_end = player.position() >= player.total_events();
        // Past the end of this recording, the others sharing its clock go
        // on: the playhead goes on with them, over this one's final state.
        if at_end && self.replay && hit.is_none() && player.playhead() < self.shared_end {
            let t = target.min(self.shared_end);
            if let Err(e) = player.seek_time(t) {
                self.set_status(format!("reading the recording: {e:#}"));
            }
            return true;
        }
        match result {
            Err(e) => self.set_status(format!("reading the recording: {e:#}")),
            Ok(_) if hit.is_some() => {
                self.mode = Mode::History { playing: false, speed };
                let t = self.timeline.rel(self.playhead());
                self.set_status(format!("watched cell changed at +{t:.3}s: {}", hit.unwrap_or_default()));
            }
            Ok(_) if at_end && !self.replay => {
                // Caught up with the present.
                self.mode = Mode::Live;
                self.set_status("caught up: following the present again");
            }
            Ok(_) if at_end => {
                self.mode = Mode::History { playing: false, speed };
                self.set_status("end of the recording");
            }
            Ok(_) => {}
        }
        true
    }

    /// Updates [`App::heap_rate`] about once per second.
    pub fn update_rates(&mut self) {
        let t = self.live.heap().total();
        let calls = t.allocs + t.frees + self.live.heap().frees_of_unknown;
        match self.rate_sample {
            Some((at, before)) if at.elapsed() >= Duration::from_secs(1) => {
                self.heap_rate = calls.saturating_sub(before) as f64 / at.elapsed().as_secs_f64();
                self.rate_sample = Some((Instant::now(), calls));
            }
            None => self.rate_sample = Some((Instant::now(), calls)),
            _ => {}
        }
    }

    // ----- status line ---------------------------------------------------

    /// What `e` says as a message of the session, before it is applied: a
    /// collector's warning or failure, a change of the collection method,
    /// or the first loss of a kind.
    fn message_of(&self, e: &Event) -> Option<String> {
        let ledger = self.live.ledger();
        match &e.body {
            Body::Warning { from, text } => Some(format!("warning: {}: {text}", from.describe())),
            Body::Fault { from, text, .. } => Some(format!("{} failed: {text}", from.describe())),
            Body::Collection { method } if ledger.method().is_some_and(|(_, m)| m != &**method) => {
                Some(format!("collection now: {method}"))
            }
            Body::Lost { loss, count } if loss.noted() && ledger.count(*loss) == 0 => {
                Some(format!("lost: {count} {}", loss.describe()))
            }
            _ => None,
        }
    }

    /// The session's ledger, for Help and the report after exit: the
    /// present's, or in a replay the recording's as of its end.
    pub fn session_ledger(&self) -> &mlv_core::Ledger {
        match &self.end_ledger {
            Some(l) if self.replay => l,
            _ => self.exit_ledger.as_ref().unwrap_or_else(|| self.live.ledger()),
        }
    }

    /// Messages of the session not read yet (see [`App::messages_read`]).
    pub fn unread(&self) -> u64 {
        self.session_ledger().message_count().saturating_sub(self.messages_read)
    }

    /// What the session's ledger said at the end.
    pub fn end(&self) -> crate::messages::SessionEnd {
        crate::messages::SessionEnd {
            pid: self.target.pid,
            name: if self.target.cmdline.is_empty() { self.target.name.clone() } else { self.target.cmdline.clone() },
            ledger: self.session_ledger().clone(),
            start_ns: self.timeline.start.unwrap_or(0),
        }
    }

    pub fn set_status(&mut self, text: impl Into<String>) {
        self.status = Some((text.into(), Instant::now()));
    }

    pub fn status(&self) -> Option<&str> {
        self.status.as_ref().filter(|(_, t)| t.elapsed() < STATUS_TTL).map(|(s, _)| s.as_str())
    }

    // ----- grid geometry ---------------------------------------------------

    pub fn geometry(&self) -> Geometry {
        let g = &self.grid;
        if g.hilbert && g.columns >= HILBERT_SIDE {
            Geometry::hilbert(g.bytes_per_cell, g.columns, HILBERT_SIDE)
        } else {
            Geometry::new(g.bytes_per_cell, g.columns)
        }
    }

    pub fn layout(&self) -> Layout {
        Layout::build_at_scale(self.view().vmas().map(|v| (v.start, v.end)), self.geometry(), !self.grid.true_scale)
    }

    /// Whether the whole layout fits on screen.
    fn fits(&self, layout: &Layout) -> bool {
        lines_fitting(layout, 0, self.grid.term_rows, self.grid.dense) >= layout.total_lines()
    }

    /// Finest granularity at which all of `ranges` fits on screen.
    fn fit_granularity(&self, ranges: &[(u64, u64)]) -> u64 {
        let template = self.geometry();
        let mut b = MIN_BYTES_PER_CELL;
        while b < MAX_BYTES_PER_CELL {
            let layout =
                Layout::build_at_scale(ranges.iter().copied(), template.with_bytes_per_cell(b), !self.grid.true_scale);
            if self.fits(&layout) {
                return b;
            }
            b *= 2;
        }
        MAX_BYTES_PER_CELL
    }

    /// Called by the renderer with the space it has, before drawing the grid.
    /// Re-fits the overview if needed, places the cursor once data exists,
    /// scrolls so that the cursor stays visible and tells the residency
    /// scanner what is on screen. Returns the layout to draw.
    pub fn prepare_grid(&mut self, columns: u64, term_rows: u64) -> Layout {
        self.grid.columns = columns.max(1);
        self.grid.term_rows = term_rows.max(1);
        if self.grid.fit {
            let ranges: Vec<(u64, u64)> = self.view().vmas().map(|v| (v.start, v.end)).collect();
            self.grid.bytes_per_cell = self.fit_granularity(&ranges);
        }
        if self.grid.cursor.is_none() {
            self.grid.cursor = self.view().first_vma().map(|v| v.start);
        }
        if let Some(c) = self.grid.cursor {
            self.grid.cursor = Some(self.geometry().cell_base(c));
        }
        let layout = self.layout();
        self.scroll_to_cursor(&layout);
        if self.hex.is_none() {
            self.publish_focus(&layout);
        }
        layout
    }

    /// Tells the residency scanner which address range is on screen, and
    /// keeps it for the minimap.
    fn publish_focus(&self, layout: &Layout) {
        let rb = layout.geometry().row_bytes();
        let (mut first, mut last) = (None, None);
        for line in self.grid.top_line..self.grid.top_line + self.grid.rows_visible {
            if let Some(Line::Row { base, .. }) = layout.line(line) {
                first = first.or(Some(base));
                last = Some(base.saturating_add(rb));
            }
        }
        if let (Some(s), Some(e)) = (first, last) {
            self.shown.set(Some((s, e)));
            if let Some(focus) = &self.focus {
                focus.set(s, e);
            }
        }
    }

    fn cursor_line(&self, layout: &Layout) -> Option<u64> {
        layout.nearest_row_line(self.grid.cursor?)
    }

    fn fitting(&self, layout: &Layout, top: u64) -> u64 {
        lines_fitting(layout, top, self.grid.term_rows, self.grid.dense)
    }

    fn scroll_to_cursor(&mut self, layout: &Layout) {
        let capacity = if self.grid.dense { 2 * self.grid.term_rows } else { self.grid.term_rows };
        let max_top = layout.total_lines().saturating_sub(capacity);
        let mut top = self.grid.top_line.min(max_top);
        if let Some(line) = self.cursor_line(layout) {
            if line < top {
                top = line;
            } else if line >= top + self.fitting(layout, top) {
                top = line.saturating_sub(capacity.saturating_sub(1));
            }
            // In dense mode folded gaps take a whole terminal row, so the
            // exact number of visible lines depends on where we start.
            while line >= top + self.fitting(layout, top) {
                top += 1;
            }
        }
        self.grid.top_line = top;
        self.grid.rows_visible = self.fitting(layout, top).min(layout.total_lines().saturating_sub(top)).max(1);
    }

    /// Next row line from `line` in direction `dir` (±1), skipping gap lines.
    fn step_row(layout: &Layout, line: u64, dir: i64) -> Option<u64> {
        let mut l = line;
        loop {
            l = if dir < 0 { l.checked_sub(1)? } else { l + 1 };
            match layout.line(l)? {
                Line::Row { .. } => return Some(l),
                Line::Gap { .. } => continue,
            }
        }
    }

    /// Moves the cursor by `dx` cells and `dy` rows. Horizontal moves wrap to
    /// the neighbouring row, and both directions jump over folded gaps.
    pub fn move_cursor(&mut self, dx: i64, dy: i64) {
        let layout = self.layout();
        let geom = layout.geometry();
        let (Some(cursor), Some(mut line)) = (self.grid.cursor, self.cursor_line(&layout)) else { return };
        let w = geom.columns as i64;
        let mut col = if layout.line_of_addr(cursor).is_some() { geom.position(cursor).0 as i64 } else { 0 };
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

    fn move_to_line(&mut self, target: LineTarget) {
        let layout = self.layout();
        let line = match target {
            LineTarget::First => 0,
            LineTarget::Last => layout.total_lines().saturating_sub(1),
        };
        let line = match layout.line(line) {
            Some(Line::Row { .. }) => line,
            _ => return,
        };
        if let Some(Line::Row { base, sub }) = layout.line(line) {
            self.grid.cursor = Some(layout.geometry().cell_at(base, 0, sub));
        }
        self.scroll_to_cursor(&layout);
    }

    /// Changes the granularity, keeping the cursor on the same screen row.
    fn set_bytes_per_cell(&mut self, bytes: u64, remember: bool) {
        let bytes = bytes.clamp(MIN_BYTES_PER_CELL, MAX_BYTES_PER_CELL);
        if bytes == self.grid.bytes_per_cell && !self.grid.fit {
            return;
        }
        let screen_row = self.cursor_line(&self.layout()).map(|l| l.saturating_sub(self.grid.top_line));
        if remember {
            self.grid.history.push(self.grid.bytes_per_cell);
        }
        let before = self.grid.bytes_per_cell;
        self.grid.fit = false;
        self.grid.bytes_per_cell = bytes;
        if let Some(c) = self.grid.cursor {
            let at = self.grid.aim.filter(|a| (c..c.saturating_add(before)).contains(a)).unwrap_or(c);
            self.grid.cursor = Some(self.geometry().cell_base(at));
        }
        let layout = self.layout();
        if let (Some(row), Some(line)) = (screen_row, self.cursor_line(&layout)) {
            self.grid.top_line = line.saturating_sub(row);
        }
        self.scroll_to_cursor(&layout);
    }

    fn zoom_in(&mut self) {
        let b = self.grid.bytes_per_cell / ZOOM_FACTOR;
        if self.grid.bytes_per_cell <= MIN_BYTES_PER_CELL {
            self.set_status(format!("already at the finest granularity ({})", format_size(MIN_BYTES_PER_CELL)));
            return;
        }
        self.set_bytes_per_cell(b, true);
    }

    fn zoom_out(&mut self) {
        if self.grid.bytes_per_cell >= MAX_BYTES_PER_CELL {
            self.set_status("already at the coarsest granularity");
            return;
        }
        self.set_bytes_per_cell(self.grid.bytes_per_cell.saturating_mul(ZOOM_FACTOR), true);
    }

    fn zoom_back(&mut self) {
        match self.grid.history.pop() {
            Some(b) => self.set_bytes_per_cell(b, false),
            None => self.set_status("no earlier zoom level"),
        }
    }

    fn fit_overview(&mut self) {
        self.grid.fit = true;
        self.grid.history.clear();
        self.set_status("fit: the whole address space on one screen");
    }

    /// Zooms so that the mapping under the cursor fills the grid.
    /// The selected range, `[start, end)`: from the anchor's cell to the
    /// cursor's, both included, at the current granularity.
    pub fn selected_range(&self) -> Option<(u64, u64)> {
        let (anchor, cursor) = (self.selection?, self.grid.cursor?);
        let geom = self.geometry();
        let (a, c) = (geom.cell_base(anchor), geom.cell_base(cursor));
        Some((a.min(c), a.max(c).saturating_add(geom.bytes_per_cell)))
    }

    /// `v`: starts a selection at the cursor's cell, or ends it.
    fn toggle_selection(&mut self) {
        if self.selection.take().is_some() {
            self.set_status("selection ended");
            return;
        }
        let Some(cursor) = self.grid.cursor else { return };
        self.selection = Some(cursor);
        self.set_status("selecting: move to the other end; Z fits it, B tells its biography, p who points into it; v or Esc ends it");
    }

    /// `Z` with a selection: the selection's mapped parts fill the screen.
    fn fit_selection(&mut self) {
        let Some((start, end)) = self.selected_range() else { return };
        let mut parts: Vec<(u64, u64)> =
            self.view().overlapping(start, end).map(|v| (v.start.max(start), v.end.min(end))).collect();
        if parts.is_empty() {
            parts.push((start, end));
        }
        let b = self.fit_granularity(&parts);
        self.set_bytes_per_cell(b, true);
        // The selection keeps its ends: the anchor at its start, the
        // cursor at its last cell.
        let geom = self.geometry();
        self.selection = Some(start);
        self.grid.cursor = Some(geom.cell_base(end - 1));
        let layout = self.layout();
        if let Some(line) = layout.line_of_addr(geom.cell_base(start)) {
            self.grid.top_line = line;
        }
        self.scroll_to_cursor(&layout);
        self.set_status(format!("selection {start:#x}…{end:#x} ({}) fits the screen", format_size(end - start)));
    }

    fn fit_vma(&mut self) {
        // The mapping under the cursor, or when its cell starts before one,
        // the first mapping in the cell: the one the inspector describes.
        let cell = self.grid.cursor.map(|c| (c, c.saturating_add(self.grid.bytes_per_cell)));
        let vma = cell.and_then(|(c, end)| self.view().vma_at(c).or_else(|| self.view().overlapping(c, end).next()));
        let Some(vma) = vma.cloned() else {
            self.set_status("no mapping under the cursor");
            return;
        };
        let b = self.fit_granularity(&[(vma.start, vma.end)]);
        self.grid.cursor = Some(vma.start);
        self.set_bytes_per_cell(b, true);
        let layout = self.layout();
        if let Some(line) = self.cursor_line(&layout) {
            self.grid.top_line = line;
        }
        self.scroll_to_cursor(&layout);
    }

    /// Jumps to the next (or previous) mapping that starts outside the
    /// cursor's cell, so that the jump is visible even at coarse zoom.
    fn jump_vma(&mut self, forward: bool) {
        let Some(cursor) = self.grid.cursor else { return };
        let b = self.grid.bytes_per_cell;
        let target = if forward {
            self.view().next_vma(cursor.saturating_add(b - 1)).map(|v| v.start)
        } else {
            self.view().prev_vma(cursor).map(|v| v.start)
        };
        match target {
            Some(addr) => self.jump_to(addr),
            None => self.set_status(if forward { "no further mapping" } else { "no earlier mapping" }),
        }
    }

    /// `E`: the latest wrong free on the map, where the inspector tells it with
    /// the stacks of the frees.
    fn show_latest_error(&mut self) {
        let latest = heapview::settled_errors(self.view().heap(), self.errors_now()).last().map(|e| e.addr);
        match latest {
            Some(addr) => self.jump_to(addr),
            None if self.view().heap().checks_frees() => self.set_status("no wrong free so far"),
            None => self.set_status(
                "frees are checked when the heap is traced from the program's start (launch) and nothing was lost",
            ),
        }
    }

    /// Says on the status line the wrong frees that settled since the last
    /// one said.
    fn announce_errors(&mut self) {
        let now = if self.live.exited().is_some() { u64::MAX } else { self.present() };
        let heap = self.live.heap();
        let fresh: Vec<&mlv_core::heap::HeapError> =
            heapview::settled_errors(heap, now).filter(|e| e.ts_ns > self.error_announced_ns).collect();
        let Some(last) = fresh.last() else { return };
        let more = if fresh.len() > 1 { format!(" (and {} more)", fresh.len() - 1) } else { String::new() };
        let text = format!("{}, thread {}{more} · E: show it", heapview::error_summary(last), last.tid);
        self.error_announced_ns = last.ts_ns;
        self.set_status(text);
    }

    /// Puts the cursor on `addr` and shows the Map tab.
    pub fn jump_to(&mut self, addr: u64) {
        self.tab = Tab::Map;
        self.grid.cursor = Some(self.geometry().cell_base(addr));
        self.grid.aim = Some(addr);
        let layout = self.layout();
        self.scroll_to_cursor(&layout);
    }

    /// The `g` prompt: a hex address, or else part of a mapping's name
    /// (searched forward from the cursor, wrapping around).
    fn goto(&mut self, input: &str) {
        let input = input.trim();
        if input.is_empty() {
            return;
        }
        if let Some(addr) = parse_addr(input) {
            if self.hex.is_some() {
                self.hex_jump(addr, true);
                return;
            }
            if self.view().vma_at(addr).is_none() {
                self.set_status(format!("{addr:#x} is not mapped; showing the nearest row"));
            }
            self.jump_to(addr);
            return;
        }
        let needle = input.to_lowercase();
        let after = self.grid.cursor.unwrap_or(0);
        let matches = |v: &&Vma| v.name.as_deref().is_some_and(|n| n.to_lowercase().contains(&needle));
        let hit = self
            .view()
            .vmas()
            .filter(|v| v.start > after)
            .find(matches)
            .or_else(|| self.view().vmas().find(matches))
            .map(|v| (v.start, v.display_name().to_string()));
        match hit {
            Some((start, name)) => {
                self.jump_to(start);
                self.set_status(format!("{name} at {start:#x}"));
            }
            None => self.goto_symbol(input),
        }
    }

    /// `g` with a name no mapping has: the functions and variables named
    /// so in the files the program maps, or failing any, those whose names
    /// contain it. `n` and `N` then go through them.
    fn goto_symbol(&mut self, input: &str) {
        let Some(finder) = self.symbols.clone() else {
            self.set_status(format!("no mapping matches {input:?}"));
            return;
        };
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
                let path = path.trim_end_matches(" (deleted)").to_string();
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
            self.set_status(format!(
                "no mapping, function or variable matches {input:?} (a function the compiler inlined everywhere has \
                 no address of its own){skipped}"
            ));
            return;
        }
        let places = found
            .found
            .iter()
            .map(|s| {
                let size = if s.size > 0 { format!(", {}", format_size(s.size)) } else { String::new() };
                (s.addr, s.size.max(1), format!("{} {} ({}{size})", s.kind.word(), s.name, short_path(&s.path)))
            })
            .collect();
        self.search = Some(Search { query: Query::Places(places), text: input.to_string() });
        self.go_to_match(true, true);
        let mut notes = String::new();
        if !found.exact {
            notes.push_str("; nothing is named so: these contain the name");
        }
        if found.more > 0 {
            notes.push_str(&format!("; {} more not listed", found.more));
        }
        notes.push_str(&skipped);
        if let Some((text, _)) = self.status.as_mut() {
            text.push_str(&notes);
        }
    }

    fn set_granularity(&mut self, input: &str) {
        match parse_size(input) {
            Some(b) if b.is_power_of_two() => {
                if !(MIN_BYTES_PER_CELL..=MAX_BYTES_PER_CELL).contains(&b) {
                    self.set_status(format!(
                        "granularity must be between {} and {}",
                        format_size(MIN_BYTES_PER_CELL),
                        format_size(MAX_BYTES_PER_CELL)
                    ));
                }
                self.set_bytes_per_cell(b, true);
            }
            Some(b) => self.set_status(format!(
                "{} is not a power of two; try {}",
                format_size(b),
                format_size(b.next_power_of_two())
            )),
            None => self.set_status(format!("cannot read {input:?} as a size (examples: 4K, 16K, 2M)")),
        }
    }

    // ----- hex view ------------------------------------------------------

    /// Opens the hex view at the cursor's cell.
    fn open_hex(&mut self) {
        let Some(cursor) = self.grid.cursor else { return };
        let past = matches!(self.mode, Mode::History { .. });
        if past && self.view().captures().is_empty() {
            self.set_status(
                "no memory contents were kept up to this moment: in the present, X keeps a range's at a mark \
                 ($ returns to live)",
            );
            return;
        }
        if !past && self.memory.is_none() {
            self.set_status("this session has no access to memory contents");
            return;
        }
        if !past && self.refused_at_end("its memory can no longer be read; contents kept at marks show in the past") {
            return;
        }
        // Where `g` went, in this cell; or the cell's first mapped byte: a
        // cell can start before its mapping.
        let cell_end = cursor.saturating_add(self.grid.bytes_per_cell);
        let first = self.view().overlapping(cursor, cell_end).next().map_or(cursor, |v| v.start.max(cursor));
        let aim = self.grid.aim.filter(|a| (cursor..cell_end).contains(a) && self.view().vma_at(*a).is_some());
        let addr = aim.unwrap_or(first);
        let addr = addr.min(hex_top_limit(1));
        self.hex = Some(HexState {
            cursor: addr & !7,
            top: (addr & !(HEX_ROW_BYTES - 1)).min(hex_top_limit(16)),
            rows: 16,
            back: Vec::new(),
        });
        self.publish_hex_focus();
    }

    /// Closes the hex view, leaving the grid cursor on the hex cursor's cell.
    fn close_hex(&mut self) {
        if let Some(hex) = self.hex.take() {
            self.jump_to(hex.cursor);
        }
    }

    /// Called by the renderer with the number of lines the hex view has.
    pub fn hex_set_rows(&mut self, rows: u64) {
        if let Some(hex) = self.hex.as_mut() {
            hex.rows = rows;
        }
        self.hex_scroll();
    }

    fn publish_hex_focus(&self) {
        if let (Some(focus), Some(hex)) = (&self.focus, &self.hex) {
            let start = hex.top - hex.top % PAGE_SIZE;
            let end = (hex.top + hex.rows * HEX_ROW_BYTES).next_multiple_of(PAGE_SIZE);
            focus.set(start, end);
        }
    }

    /// Moves the hex cursor to `addr` (8-aligned), scrolling as needed.
    fn hex_jump(&mut self, addr: u64, remember: bool) {
        let Some(hex) = self.hex.as_mut() else { return };
        if remember {
            hex.back.push(hex.cursor);
        }
        hex.cursor = addr.min(hex_top_limit(1)) & !7;
        self.hex_scroll();
    }

    fn hex_scroll(&mut self) {
        let Some(hex) = self.hex.as_mut() else { return };
        let line = hex.cursor & !(HEX_ROW_BYTES - 1);
        let rows = hex.rows.max(1);
        if line < hex.top {
            hex.top = line;
        } else if line >= hex.top + rows * HEX_ROW_BYTES {
            hex.top = line - (rows - 1) * HEX_ROW_BYTES;
        }
        // The window may grow (a taller terminal) past the limit.
        hex.top = hex.top.min(hex_top_limit(rows));
        self.publish_hex_focus();
    }

    /// The 8-byte value under the hex cursor (see [`App::hex_read`]).
    pub fn hex_word(&mut self) -> Result<u64, String> {
        let cursor = self.hex.as_ref().ok_or("hex view is closed")?.cursor;
        self.hex_read(cursor, 8).map(|b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }

    /// Where the hex view's bytes come from. In the past, from one capture
    /// at a time: the latest at or before the moment shown that covers the hex
    /// cursor, or else one of the lines on screen.
    pub fn hex_source(&self) -> HexSource {
        if !matches!(self.mode, Mode::History { .. }) {
            return HexSource::Present;
        }
        let Some(hex) = &self.hex else { return HexSource::NotCaptured };
        let view = self.view();
        let end = hex.top.saturating_add(hex.rows.max(1) * HEX_ROW_BYTES);
        let found = view
            .capture_covering(hex.cursor)
            .or_else(|| view.captures().iter().rev().find(|(_, c)| c.start < end && c.end > hex.top));
        match found {
            Some((ts, c)) => HexSource::Captured { ts: *ts, capture: c.clone() },
            None => HexSource::NotCaptured,
        }
    }

    /// `len` bytes at `addr`, within one page, for the hex view. In the
    /// present, read from the program, and only where its page is in RAM:
    /// reading any other page would bring it in, changing the very thing
    /// observed; not at all once it has ended, when its pid may name
    /// another process. In the past, from the capture [`App::hex_source`]
    /// picks, whose bytes the player reads from the recording.
    pub fn hex_read(&mut self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        let (ts, capture) = match self.hex_source() {
            HexSource::Present if self.live.exited().is_some() => {
                return Err("the program has ended: its memory is no longer read".into());
            }
            HexSource::Present => return read_resident(self.view(), self.memory.as_deref(), addr, len),
            HexSource::NotCaptured => return Err("not kept: no contents were kept here up to this moment".into()),
            HexSource::Captured { ts, capture } => (ts, capture),
        };
        let at = &capture.label;
        match capture.read(addr, len as u64) {
            Err(Missing::Outside) => return Err(format!("outside what {at} kept")),
            Err(Missing::Unmapped) => return Err(format!("not mapped at {at}")),
            Err(Missing::Page(state)) => return Err(format!("{} at {at}: not kept", state.describe())),
            Ok(_) | Err(Missing::NotHeld) => {}
        }
        let held = self.player.as_mut().map(|p| p.capture(ts));
        let full = match held {
            Some(Ok(Some(full))) => full,
            Some(Ok(None)) => return Err(format!("the rewind buffer no longer holds what {at} kept")),
            Some(Err(e)) => return Err(format!("reading what {at} kept: {e:#}")),
            None => return Err("no recording to read from".into()),
        };
        match full.read(addr, len as u64) {
            Ok(bytes) if bytes.len() == len => Ok(bytes.to_vec()),
            Ok(_) | Err(_) => Err(format!("{} at {at}: not kept", PageCopy::Unreadable.describe())),
        }
    }

    /// Follows the pointer under the hex cursor, if it points into a mapping.
    fn follow_pointer(&mut self) {
        match self.hex_word() {
            Ok(v) if self.view().vma_at(v).is_some() => {
                self.hex_jump(v, true);
                let name = self.view().vma_at(v).map(|m| m.display_name().to_string()).unwrap_or_default();
                self.set_status(format!("followed {v:#x} into {name} (Backspace returns)"));
            }
            Ok(v) => self.set_status(format!("{v:#x} does not point into any mapping")),
            Err(e) => self.set_status(e),
        }
    }

    /// Keys of the hex view. Returns false for keys it does not handle.
    fn handle_hex_key(&mut self, key: KeyEvent) -> bool {
        let Some(hex) = self.hex.as_ref() else { return false };
        let page = hex.rows.saturating_sub(1).max(1) * HEX_ROW_BYTES;
        let cursor = hex.cursor;
        let step = |delta: i64| cursor.saturating_add_signed(delta);
        match key.code {
            KeyCode::Esc | KeyCode::Char('x') => self.close_hex(),
            KeyCode::Left | KeyCode::Char('h') => self.hex_jump(step(-8), false),
            KeyCode::Right | KeyCode::Char('l') => self.hex_jump(step(8), false),
            KeyCode::Up | KeyCode::Char('k') => self.hex_jump(step(-(HEX_ROW_BYTES as i64)), false),
            KeyCode::Down | KeyCode::Char('j') => self.hex_jump(step(HEX_ROW_BYTES as i64), false),
            KeyCode::PageUp => self.hex_jump(step(-(page as i64)), false),
            KeyCode::PageDown => self.hex_jump(step(page as i64), false),
            KeyCode::Char('f') | KeyCode::Enter => self.follow_pointer(),
            KeyCode::Backspace => {
                let back = self.hex.as_mut().and_then(|h| h.back.pop());
                match back {
                    Some(addr) => self.hex_jump(addr, false),
                    None => self.set_status("no earlier position"),
                }
            }
            _ => return false,
        }
        true
    }

    // ----- mappings table ------------------------------------------------

    /// Mappings in the table's current sort order.
    pub fn sorted_mappings(&self) -> Vec<&Vma> {
        let mut v: Vec<&Vma> = self.view().vmas().collect();
        let usage = |x: &Vma, f: fn(&mlv_core::VmaUsage) -> u64| self.view().usage(x).map(f).unwrap_or(0);
        match self.mappings_sort {
            SortKey::Address => {}
            SortKey::Size => v.sort_by_key(|x| std::cmp::Reverse(x.len())),
            SortKey::Rss => v.sort_by_key(|x| std::cmp::Reverse(usage(x, |u| u.rss))),
            SortKey::Swap => v.sort_by_key(|x| std::cmp::Reverse(usage(x, |u| u.swap))),
        }
        v
    }

    // ----- keys ------------------------------------------------------------

    pub fn handle_key(&mut self, key: KeyEvent) {
        self.handle_key_inner(key);
        self.sync_focus(true);
    }

    /// The map's cell at screen position `(x, y)`, as last drawn.
    pub fn cell_at(&self, x: u16, y: u16) -> Option<u64> {
        let h = self.grid_hits.as_ref()?;
        if x < h.x || x >= h.right || y < h.y {
            return None;
        }
        let (base, sub) = (*h.rows.get((y - h.y) as usize)?)?;
        let col = ((x - h.x) / h.cell_w) as u64;
        (col < h.geom.columns).then(|| base + h.geom.index_at(col, sub) * h.geom.bytes_per_cell)
    }

    /// The mouse: on the map, a click moves the cursor, a drag selects a range
    /// as `v` does, and the wheel zooms in or out at the cell under the
    /// pointer; elsewhere the wheel scrolls as `k` and `j` do, and zooms in
    /// time in the full-screen timeline. Returns whether anything changed.
    pub fn handle_mouse(&mut self, ev: MouseEvent) -> bool {
        if self.prompt.is_some() {
            return false;
        }
        let on_map = self.tab == Tab::Map && self.hex.is_none() && self.time_view.is_none();
        let cell = if on_map { self.cell_at(ev.column, ev.row) } else { None };
        match ev.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                let Some(addr) = cell else { return false };
                (self.selection, self.grid.cursor, self.grid.aim) = (None, Some(addr), None);
                self.drag_from = Some(addr);
            }
            MouseEventKind::Drag(MouseButton::Left) => {
                let (Some(from), Some(addr)) = (self.drag_from, cell) else { return false };
                if addr != from && self.selection.is_none() {
                    self.selection = Some(from);
                    self.set_status("selecting: Z fits it, B tells its biography, p who points into it; Esc ends it");
                }
                self.grid.cursor = Some(addr);
            }
            MouseEventKind::Up(_) => {
                self.drag_from = None;
                return false;
            }
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                let up = ev.kind == MouseEventKind::ScrollUp;
                if on_map {
                    let Some(addr) = cell else { return false };
                    (self.grid.cursor, self.grid.aim) = (Some(addr), None);
                    if up { self.zoom_in() } else { self.zoom_out() }
                } else {
                    let key = match (self.time_view.is_some(), up) {
                        (true, true) => '+',
                        (true, false) => '-',
                        (false, true) => 'k',
                        (false, false) => 'j',
                    };
                    self.handle_key(KeyEvent::from(KeyCode::Char(key)));
                }
            }
            _ => return false,
        }
        self.sync_focus(true);
        true
    }

    /// Tells the collectors what to collect for the color mode, while this
    /// session is `shown`. Write heat costs the program page faults, access
    /// heat and the copy-on-write scan cost memlive time in the kernel:
    /// each is collected only while shown, and not at all for a process
    /// whose session is not the one shown.
    pub fn sync_focus(&self, shown: bool) {
        if let Some(focus) = &self.focus {
            focus.set_heat(shown && self.color_mode == ColorMode::Writes);
            focus.set_access_heat(shown && self.color_mode == ColorMode::Accesses);
            focus.set_sharing(shown && self.color_mode == ColorMode::Sharing);
        }
    }

    /// Shows the map the way `other` does: the same tab, color mode and
    /// display toggles, while where it looks (cursor, granularity) stays
    /// this session's own. A heap color mode needs allocations traced here
    /// too, and the diff mode a baseline of its own; otherwise the color
    /// mode stays as it was.
    pub fn adopt_look(&mut self, other: &App) {
        self.tab = other.tab;
        let mode = other.color_mode;
        if mode != ColorMode::Diff && (!mode.is_heap() || self.live.heap().since_ns.is_some()) {
            self.color_mode = mode;
        }
        let g = &other.grid;
        (self.grid.hilbert, self.grid.dense, self.grid.borders, self.grid.shading, self.grid.bars) =
            (g.hilbert, g.dense, g.borders, g.shading, g.bars);
        self.grid.true_scale = g.true_scale;
        self.minimap = other.minimap;
        // The processes share one clock: the full-screen timeline stays open on
        // the same window of time.
        self.hold_timeline = other.hold_timeline;
        self.time_view = other.time_view.clone();
    }

    /// Starts this session's view as `other`'s: its look, and where it
    /// looks, cursor and granularity included. A forked child starts with
    /// its parent's address space, so it opens on the same memory.
    pub fn adopt_view(&mut self, other: &App) {
        self.adopt_look(other);
        self.grid = other.grid.clone();
        self.keyed = std::cell::RefCell::new(other.keyed.borrow().clone());
    }

    fn handle_key_inner(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        if self.prompt.is_some() {
            self.handle_prompt_key(key);
            return;
        }
        if self.time_view.is_some() && self.handle_time_view_key(key) {
            return;
        }
        if self.tab == Tab::Map && self.hex.is_some() && self.handle_hex_key(key) {
            return;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('c') if ctrl => self.quit = true,
            KeyCode::Tab => self.tab = Tab::ALL[(self.tab.index() + 1) % Tab::ALL.len()],
            KeyCode::BackTab => self.tab = Tab::ALL[(self.tab.index() + Tab::ALL.len() - 1) % Tab::ALL.len()],
            KeyCode::Char(d @ '1'..='8') => self.tab = Tab::ALL[(d as u8 - b'1') as usize],
            KeyCode::Char('?') => self.tab = Tab::Help,
            KeyCode::Char(' ') => self.toggle_pause(),
            KeyCode::Char(',') => self.step(false),
            KeyCode::Char('.') => self.step(true),
            KeyCode::Char('<') => self.scrub(-1.0),
            KeyCode::Char('>') => self.scrub(1.0),
            KeyCode::Char('(') => self.change_speed(0.5),
            KeyCode::Char(')') => self.change_speed(2.0),
            KeyCode::Char('^') => self.go_start(),
            KeyCode::Char('$') => self.go_live(),
            KeyCode::Char('m') => self.set_mark(),
            KeyCode::Char('\'') => self.jump_to_next_mark(),
            KeyCode::Char('T') => {
                self.hold_timeline = !self.hold_timeline;
                self.set_status(if self.hold_timeline {
                    "while paused, the timeline holds still too (T: let it grow to the present)"
                } else {
                    "while paused, the timeline grows to the present and counts the seconds behind live (T: hold it)"
                });
            }
            KeyCode::Char('t') => {
                self.time_view = Some(TimeView::default());
                self.set_status("the timeline, full screen: h l move its cursor, + - zoom, Enter shows that moment");
            }
            KeyCode::Char('w') => self.toggle_watch(),
            KeyCode::Char('W') => self.request_walk(WalkBound::Budget),
            KeyCode::Char('A') => self.request_walk(WalkBound::Whole),
            KeyCode::Char('X') => self.capture_contents(),
            KeyCode::Char('B') if self.tab != Tab::Events => self.open_biography(),
            KeyCode::Char('p') => self.who_points_here(),
            KeyCode::Char('M') => {
                self.minimap = !self.minimap;
                self.set_status(if self.minimap { "minimap on (M)" } else { "minimap off (M)" });
            }
            KeyCode::Char('R') => self.scan_pointers(FindingsKind::Leaks),
            KeyCode::Char('E') => self.show_latest_error(),
            KeyCode::Char('c') => {
                let traced = self.view().heap().since_ns.is_some();
                let calls = self.view().origins_in(0, u64::MAX).next().is_some();
                self.color_mode = self.color_mode.next(traced, calls);
                if self.color_mode == ColorMode::Writes && !self.write_heat {
                    self.color_mode = self.color_mode.next(traced, calls);
                }
                if self.color_mode == ColorMode::Writes && self.focus.is_some() {
                    self.set_status(
                        "color by recent writes: memlive clears the program's soft-dirty bits every second, \
                         and its first write to each page after that costs it a page fault",
                    );
                } else if self.color_mode == ColorMode::Sharing && self.focus.is_some() {
                    self.set_status(
                        "color by sharing: pages in RAM that share their frame with other mappings, scanned twice \
                         a second; after a fork, the child's copy-on-write pages",
                    );
                } else if self.color_mode == ColorMode::Accesses && self.focus.is_some() {
                    self.set_status(
                        "color by recent accesses: every second memlive marks the pages in view idle and reads \
                         back which were used (needs root; costs memlive about 1 µs per page in RAM)",
                    );
                } else {
                    self.set_status(format!("color by {}", self.color_mode.label()));
                }
            }
            KeyCode::Char('d') => self.toggle_diff(),
            KeyCode::Char('g') => self.prompt = Some(Prompt { kind: PromptKind::Goto, input: String::new() }),
            KeyCode::Char('=') => self.prompt = Some(Prompt { kind: PromptKind::Granularity, input: String::new() }),
            KeyCode::Char('/') => self.prompt = Some(Prompt { kind: PromptKind::Search, input: String::new() }),
            KeyCode::Char('n') => self.next_match(true),
            KeyCode::Char('N') => self.next_match(false),
            KeyCode::Esc if self.tab == Tab::Events && self.findings.is_some() => self.findings = None,
            KeyCode::Esc if self.tab == Tab::Events && self.biography.is_some() => self.biography = None,
            KeyCode::Esc if self.tab == Tab::Events && !self.events_filter.is_empty() => {
                self.events_filter = EventFilter::default();
                self.events_scroll = 0;
                self.set_status("events: everything kept");
            }
            KeyCode::Esc if self.tab == Tab::Map && self.hex.is_none() && self.selection.is_some() => {
                self.selection = None;
                self.set_status("selection ended");
            }
            KeyCode::Esc => self.status = None,
            _ => match self.tab {
                Tab::Map => self.handle_map_key(key),
                Tab::Mappings => self.handle_mappings_key(key),
                Tab::Sites => self.handle_sites_key(key),
                Tab::Threads => self.handle_threads_key(key),
                Tab::Events => self.handle_events_key(key),
                Tab::Help => self.handle_help_key(key),
                Tab::Stats => {}
                Tab::Malloc => {
                    let n = self.view().heap().malloc.as_ref().map_or(0, |m| m.arenas.len());
                    self.malloc_selected = list_nav(key, self.malloc_selected, n, self.grid.rows_visible as usize);
                }
            },
        }
    }

    fn handle_map_key(&mut self, key: KeyEvent) {
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);
        let step = if shift { BIG_STEP } else { 1 };
        let page = self.grid.rows_visible.saturating_sub(1).max(1) as i64;
        match key.code {
            KeyCode::Left | KeyCode::Char('h') => self.move_cursor(-step, 0),
            KeyCode::Right | KeyCode::Char('l') => self.move_cursor(step, 0),
            KeyCode::Up | KeyCode::Char('k') => self.move_cursor(0, -step),
            KeyCode::Down | KeyCode::Char('j') => self.move_cursor(0, step),
            KeyCode::Char('H') => self.move_cursor(-BIG_STEP, 0),
            KeyCode::Char('L') => self.move_cursor(BIG_STEP, 0),
            KeyCode::Char('K') => self.move_cursor(0, -BIG_STEP),
            KeyCode::Char('J') => self.move_cursor(0, BIG_STEP),
            KeyCode::PageUp => self.move_cursor(0, -page),
            KeyCode::PageDown => self.move_cursor(0, page),
            KeyCode::Home => self.move_to_line(LineTarget::First),
            KeyCode::End => self.move_to_line(LineTarget::Last),
            KeyCode::Char('+') | KeyCode::Enter => self.zoom_in(),
            KeyCode::Char('-') => self.zoom_out(),
            KeyCode::Backspace => self.zoom_back(),
            KeyCode::Char('0') => self.fit_overview(),
            KeyCode::Char('Z') if self.selection.is_some() => self.fit_selection(),
            KeyCode::Char('Z') => self.fit_vma(),
            KeyCode::Char('v') => self.toggle_selection(),
            KeyCode::Char(']') => self.jump_vma(true),
            KeyCode::Char('[') => self.jump_vma(false),
            KeyCode::Char('}') => self.jump_allocation(true),
            KeyCode::Char('{') => self.jump_allocation(false),
            KeyCode::Char('s') => self.toggle_solo(),
            KeyCode::Char('i') => self.pick_block(1),
            KeyCode::Char('I') => self.pick_block(-1),
            KeyCode::Char('x') => self.open_hex(),
            KeyCode::Char('F') => {
                self.grid.flashes = !self.grid.flashes;
                self.flashes.clear();
                self.set_status(if self.grid.flashes {
                    "flashes on: cells changed in the last second are brighter; ▏▕ outlines freed memory where \
                     nothing lives now"
                } else {
                    "flashes off"
                });
            }
            KeyCode::Char('b') => {
                self.grid.borders = !self.grid.borders;
                self.set_status(if self.grid.borders { "contours between mappings on" } else { "contours off" });
            }
            KeyCode::Char('o') => {
                self.grid.shading = !self.grid.shading;
                self.set_status(if self.grid.shading {
                    "shades on: the less of a cell is in RAM, the darker its color"
                } else {
                    "shades off: every cell in its full color"
                });
            }
            KeyCode::Char('f') => {
                self.grid.bars = !self.grid.bars;
                self.set_status(if self.grid.bars {
                    "bars on: a cell's bar is as high as its mapped share (in heaps: its live blocks)"
                } else {
                    "bars off: every cell drawn whole"
                });
            }
            KeyCode::Char('u') => {
                self.grid.true_scale = !self.grid.true_scale;
                self.set_status(if self.grid.true_scale {
                    "true scale: unmapped memory is drawn at its size, nothing folded (u folds it again)"
                } else {
                    "long unmapped stretches folded into one line each (u: true scale)"
                });
            }
            KeyCode::Char('D') => {
                self.grid.dense = !self.grid.dense;
                self.set_status(if self.grid.dense { "dense mode: two cells per character" } else { "block mode" });
            }
            KeyCode::Char('C') => {
                self.grid.hilbert = !self.grid.hilbert;
                self.set_status(if self.grid.hilbert {
                    "Hilbert layout: 8×8 tiles keep nearby addresses together"
                } else {
                    "linear layout"
                });
            }
            _ => {}
        }
    }

    fn handle_mappings_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('s') => {
                self.mappings_sort = self.mappings_sort.next();
                self.mappings_selected = 0;
                self.set_status(format!("sorted by {}", self.mappings_sort.label()));
            }
            KeyCode::Enter => {
                if let Some(start) = self.sorted_mappings().get(self.mappings_selected).map(|v| v.start) {
                    self.jump_to(start);
                }
            }
            _ => {
                let n = self.view().vma_count();
                self.mappings_selected = list_nav(key, self.mappings_selected, n, self.grid.rows_visible as usize);
            }
        }
    }

    fn handle_sites_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('s') => {
                self.sites_sort = self.sites_sort.next();
                self.sites_selected = 0;
                self.set_status(format!("sites sorted by {}", self.sites_sort.label()));
            }
            KeyCode::Right | KeyCode::Char('l') => {
                let Some(line) = self.sites_lines().into_iter().nth(self.sites_selected) else { return };
                match line {
                    SitesLine::Site(row) if row.stacks == 0 => {
                        self.set_status("a pool's blocks are counted by pool: no call paths to show")
                    }
                    SitesLine::Site(row) => {
                        self.sites_open = Some(row.name.clone());
                        // The site opened before closes: stay on this one.
                        self.sites_selected = self
                            .sites_lines()
                            .iter()
                            .position(|l| matches!(l, SitesLine::Site(r) if r.name == row.name))
                            .unwrap_or(0);
                        self.set_status(format!(
                            "{}: its call paths, callers innermost first (h closes it)",
                            heapview::short_name(&row.name)
                        ));
                    }
                    SitesLine::Path { .. } => {}
                }
            }
            KeyCode::Left | KeyCode::Char('h') => {
                // Back to the site's own line, from one of its paths.
                if let Some(open) = self.sites_open.take() {
                    let at = self
                        .sites_lines_open(None)
                        .iter()
                        .position(|l| matches!(l, SitesLine::Site(r) if r.name == open));
                    self.sites_selected = at.unwrap_or(0);
                }
            }
            KeyCode::Enter => {
                let Some(line) = self.sites_lines().into_iter().nth(self.sites_selected) else { return };
                let (name, stacks) = match line {
                    SitesLine::Site(row) => (row.name, None),
                    SitesLine::Path { site, path, .. } => (site, Some(path.stacks)),
                };
                // Show the site on the map: solo it and go to its first block
                // (of the path, on a path's line).
                let heap = self.view().heap();
                let first = heap
                    .allocations()
                    .find(|(_, al)| match &stacks {
                        Some(stacks) => stacks.binary_search(&al.stack).is_ok(),
                        None => heapview::site_name(heap, al.stack) == name,
                    })
                    .map(|(a, _)| a);
                self.solo = Some(Solo::Site(name.clone()));
                if !self.color_mode.is_heap() {
                    self.color_mode = ColorMode::Site;
                }
                match first {
                    Some(a) => self.jump_to(a),
                    None => self.tab = Tab::Map,
                }
                self.set_status(format!("solo: {} (s on the map ends it)", heapview::short_name(&name)));
            }
            _ => {
                // The table has one line per site, and several call stacks
                // can share one: count the lines, not the stacks.
                let n = self.sites_lines().len();
                self.sites_selected = list_nav(key, self.sites_selected, n, self.grid.rows_visible as usize);
            }
        }
    }

    /// The cursor's cell, `[start, end)`.
    pub fn cursor_cell(&self) -> Option<(u64, u64)> {
        self.grid.cursor.map(|c| (c, c.saturating_add(self.grid.bytes_per_cell)))
    }

    /// The events of the log the Events tab lists, through its filter.
    pub fn events_shown(&self) -> Vec<&Event> {
        let cell = self.cursor_cell();
        self.view().event_log().iter().filter(|e| self.events_filter.matches(e, cell)).collect()
    }

    /// The events of the open biography the Events tab lists, through its
    /// filter, as indices into the biography's events.
    pub fn biography_shown(&self) -> Vec<usize> {
        let Some(BiographyView { state: BiographyState::Done(b), .. }) = &self.biography else { return Vec::new() };
        let cell = self.cursor_cell();
        (0..b.events.len()).filter(|&i| self.events_filter.matches(&b.events[i].1, cell)).collect()
    }

    /// The lines of the Sites tab as they are drawn.
    pub fn sites_lines(&self) -> Vec<SitesLine> {
        self.sites_lines_open(self.sites_open.as_deref())
    }

    /// The lines of the Sites tab with the site `open` open, each site with
    /// its trend at the playhead.
    fn sites_lines_open(&self, open: Option<&str>) -> Vec<SitesLine> {
        let trends = self.timeline.site_trends(self.playhead());
        heapview::sites_lines_with(self.view().heap(), self.diff.as_ref(), self.sites_sort, open, Some(&trends))
    }

    /// `i` and `I` on the map: the next or previous block of the cursor's
    /// cell, whose call stack the inspector shows.
    fn pick_block(&mut self, step: i64) {
        let Some(cursor) = self.grid.cursor else { return };
        let end = cursor.saturating_add(self.grid.bytes_per_cell);
        if end - cursor > heapview::BLOCK_LIST_MAX_CELL {
            self.set_status("the inspector lists blocks in cells of 64 KiB or less: zoom in (+) to step through them");
            return;
        }
        let n = heapview::cell_blocks(self.view().heap(), cursor, end).len();
        if n == 0 {
            self.set_status("no traced block in this cell");
            return;
        }
        let next = (self.picked_block(cursor) as i64 + step).rem_euclid(n as i64) as usize;
        self.picked = Some((cursor, next));
        self.set_status(format!("block {} of {n} in this cell (i next, I previous)", next + 1));
    }

    /// The index of the block picked in the cell at `cell`: the first one
    /// until `i` picks another, and again once the cursor moves.
    pub fn picked_block(&self, cell: u64) -> usize {
        match self.picked {
            Some((at, i)) if at == cell => i,
            _ => 0,
        }
    }

    /// `s` on the map: keep only the site or thread of the block under the
    /// cursor, or end solo mode.
    fn toggle_solo(&mut self) {
        if self.solo.take().is_some() {
            self.set_status("solo off");
            return;
        }
        let Some(cursor) = self.grid.cursor else { return };
        let heap = self.view().heap();
        let s = heap.summary(cursor, cursor.saturating_add(self.grid.bytes_per_cell));
        if s.allocated == 0 {
            self.set_status("no traced block under the cursor to solo");
            return;
        }
        let solo = if self.color_mode == ColorMode::Thread {
            Solo::Thread(s.top_tid)
        } else {
            Solo::Site(heapview::site_name(heap, s.top_stack))
        };
        if !self.color_mode.is_heap() {
            self.color_mode = ColorMode::Site;
        }
        let label = match &solo {
            Solo::Site(n) => format!("site {}", heapview::short_name(n)),
            Solo::Thread(t) => format!("thread {t}"),
        };
        self.solo = Some(solo);
        self.set_status(format!("solo: {label} (s again ends it)"));
    }

    /// `d`: take the current heap as the baseline to compare with, or drop it.
    fn toggle_diff(&mut self) {
        if self.diff.take().is_some() {
            if self.color_mode == ColorMode::Diff {
                self.color_mode = ColorMode::Site;
            }
            self.set_status("diff off");
            return;
        }
        if self.view().heap().since_ns.is_none() {
            self.set_status("diff compares heaps: it needs allocation tracing (`memlive run`, or root)");
            return;
        }
        let ts = self.playhead();
        self.diff = Some(Baseline { heap: self.view().heap().clone(), ts_ns: ts });
        self.color_mode = ColorMode::Diff;
        self.set_status(format!(
            "baseline taken at +{:.1}s: green grew, orange shrank since; Sites shows growth; d ends it",
            self.timeline.rel(ts)
        ));
    }

    fn jump_allocation(&mut self, forward: bool) {
        let Some(cursor) = self.grid.cursor else { return };
        let heap = self.view().heap();
        let cell_end = cursor.saturating_add(self.grid.bytes_per_cell);
        let next = if forward { heap.next_after(cell_end.saturating_sub(1)) } else { heap.prev_before(cursor) };
        match next.map(|(a, _)| a) {
            Some(a) => self.jump_to(a),
            None => self.set_status("no more traced blocks in that direction"),
        }
    }

    fn handle_threads_key(&mut self, key: KeyEvent) {
        if key.code != KeyCode::Enter {
            let n = self.view().threads().len();
            self.threads_selected = list_nav(key, self.threads_selected, n, self.grid.rows_visible as usize);
            return;
        }
        let Some(t) = self.view().threads().values().nth(self.threads_selected) else { return };
        // Where the thread is in its stack right now, else its stack.
        let main_stack = || self.view().vmas().find(|v| v.name.as_deref() == Some("[stack]")).map(|v| v.end - 1);
        let stack_top =
            t.stack.map(|(_, end)| end - 1).or_else(|| (t.tid == self.target.pid).then(main_stack).flatten());
        match t.sp.or(stack_top) {
            Some(addr) => self.jump_to(addr),
            None => self.set_status("this thread's stack is not known (thread creation is traced only with eBPF)"),
        }
    }

    fn handle_events_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Char('f') && self.findings.is_none() {
            let input = self.events_filter.text.clone();
            self.prompt = Some(Prompt { kind: PromptKind::EventFilter, input });
            return;
        }
        if let Some(view) = self.findings.as_mut() {
            let last = view.len().saturating_sub(1);
            let page = self.grid.rows_visible as usize;
            view.selected = match key.code {
                KeyCode::Up | KeyCode::Char('k') => view.selected.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => (view.selected + 1).min(last),
                KeyCode::PageUp => view.selected.saturating_sub(page),
                KeyCode::PageDown => (view.selected + page).min(last),
                KeyCode::Home => 0,
                KeyCode::End => last,
                _ => view.selected,
            };
            if key.code == KeyCode::Enter {
                self.show_finding();
            }
            return;
        }
        if self.biography.is_some() {
            let n = self.biography_shown().len();
            let Some(view) = self.biography.as_mut() else { return };
            view.selected = view.selected.min(n.saturating_sub(1));
            let page = self.grid.rows_visible as usize;
            let last = n.saturating_sub(1);
            view.selected = match key.code {
                KeyCode::Up | KeyCode::Char('k') => view.selected.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => (view.selected + 1).min(last),
                KeyCode::PageUp => view.selected.saturating_sub(page),
                KeyCode::PageDown => (view.selected + page).min(last),
                KeyCode::Home => 0,
                KeyCode::End => last,
                _ => view.selected,
            };
            match key.code {
                KeyCode::Enter => self.show_biography_moment(),
                KeyCode::Char('B') => self.biography = None,
                _ => {}
            }
            return;
        }
        if key.code == KeyCode::Char('B') {
            match self.events_filter.range_with(self.cursor_cell()) {
                Some((start, end)) => self.open_biography_of(start, end),
                None => self.set_status("B reads the history of a range: give the filter one (f), or `cell`"),
            }
            return;
        }
        let n = self.events_shown().len();
        let page = self.grid.rows_visible as usize;
        self.events_scroll = match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.events_scroll + 1,
            KeyCode::Down | KeyCode::Char('j') => self.events_scroll.saturating_sub(1),
            KeyCode::PageUp => self.events_scroll + page,
            KeyCode::PageDown => self.events_scroll.saturating_sub(page),
            KeyCode::Home => n,
            KeyCode::End => 0,
            _ => self.events_scroll,
        }
        .min(n.saturating_sub(1));
    }

    /// Scrolls the help tab; drawing keeps it within the text.
    fn handle_help_key(&mut self, key: KeyEvent) {
        const PAGE: u16 = 10;
        self.help_scroll = match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.help_scroll.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => self.help_scroll.saturating_add(1),
            KeyCode::PageUp => self.help_scroll.saturating_sub(PAGE),
            KeyCode::PageDown => self.help_scroll.saturating_add(PAGE),
            KeyCode::Home => 0,
            KeyCode::End => u16::MAX,
            _ => self.help_scroll,
        };
    }

    fn handle_prompt_key(&mut self, key: KeyEvent) {
        let Some(prompt) = self.prompt.as_mut() else { return };
        match key.code {
            KeyCode::Esc => self.prompt = None,
            KeyCode::Backspace => {
                prompt.input.pop();
            }
            KeyCode::Char(c) => prompt.input.push(c),
            KeyCode::Enter => {
                let Prompt { kind, input } = self.prompt.take().expect("prompt is set");
                match kind {
                    PromptKind::Goto => self.goto(&input),
                    PromptKind::Granularity => self.set_granularity(&input),
                    PromptKind::Search => self.start_search(&input),
                    PromptKind::EventFilter => match EventFilter::parse(&input) {
                        Ok(f) => {
                            self.events_filter = f;
                            self.events_scroll = 0;
                            if let Some(view) = self.biography.as_mut() {
                                view.selected = usize::MAX;
                            }
                        }
                        Err(e) => self.set_status(e),
                    },
                }
            }
            _ => {}
        }
    }
}

/// Reads `len` bytes at `addr` (within one page) if the page is known to be
/// resident. Pages that are not resident are not read, because reading
/// would make the kernel fault them in (or swap them in).
pub fn read_resident(
    model: &Model,
    memory: Option<&dyn MemoryReader>,
    addr: u64,
    len: usize,
) -> Result<Vec<u8>, String> {
    let memory = memory.ok_or("no access to memory contents in this session")?;
    match model.residency().page(addr) {
        None => return Err("page not scanned yet".into()),
        Some(f) if !f.has(PageFlags::PRESENT) => {
            return Err(if f.has(PageFlags::SWAPPED) {
                "page is swapped out (not read, to avoid swapping it in)".into()
            } else {
                "page is not resident (never touched)".into()
            });
        }
        Some(_) => {}
    }
    let mut buf = vec![0; len];
    let n = memory.read(addr, &mut buf)?;
    if n < len {
        return Err("address not readable".into());
    }
    Ok(buf)
}

enum LineTarget {
    First,
    Last,
}

/// Up/down/page/home/end navigation in a list of `len` items.
fn list_nav(key: KeyEvent, selected: usize, len: usize, page: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let next = match key.code {
        KeyCode::Up | KeyCode::Char('k') => selected.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => selected + 1,
        KeyCode::PageUp => selected.saturating_sub(page.max(1)),
        KeyCode::PageDown => selected + page.max(1),
        KeyCode::Home => 0,
        KeyCode::End => len - 1,
        _ => selected,
    };
    next.min(len - 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::vma::classify;
    use mlv_core::{Body, Perms, Source};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    /// Once the program has ended, its pid may name another process: a walk
    /// (`W`, or `A` for the whole heap), a copy of contents, a pointer scan or
    /// a read of its memory is refused with a message, rather than asked of the
    /// collectors that stop and read the program by its pid. They were asked,
    /// and a walk asked for 2 s after the end stopped the threads of the
    /// process given the pid.
    #[test]
    fn what_stops_or_reads_the_program_is_refused_once_it_has_ended() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Scans(Arc<AtomicUsize>);
        impl PointerScanner for Scans {
            fn who_points(&self, _: u64, _: u64, _: usize) -> Result<Vec<PointerHit>, String> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(Vec::new())
            }
            fn reachability(&self, _: &[(u64, u64)]) -> Result<Reachability, String> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(Reachability::default())
            }
        }
        struct Reads(Arc<AtomicUsize>);
        impl MemoryReader for Reads {
            fn read(&self, _: u64, buf: &mut [u8]) -> Result<usize, String> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(buf.len())
            }
        }
        let (scans, reads) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (walk_tx, walks) = std::sync::mpsc::sync_channel(1);
        let (copy_tx, copies) = std::sync::mpsc::sync_channel(4);
        let mut app = app_with(&[(0x10000, 0x30000, "")])
            .with_heap_walker(walk_tx, true)
            .with_capturer(copy_tx)
            .with_pointer_scanner(Arc::new(Scans(scans.clone())))
            .with_memory(Box::new(Reads(reads.clone())));
        fixed_grid(&mut app);
        app.apply_live(Event::new(5, Source::ProcPoll, Body::Exit(mlv_core::ExitInfo::default())));
        for k in ['W', 'A', 'X', 'p', 'R', 'x'] {
            app.status = None;
            app.handle_key(key(KeyCode::Char(k)));
            let status = app.status.as_ref().map(|s| s.0.clone()).unwrap_or_default();
            assert!(status.starts_with("the program has ended: "), "{k}: {status}");
        }
        assert!(walks.try_recv().is_err(), "a walk was asked for");
        assert!(copies.try_recv().is_err(), "a copy was asked for");
        assert!(app.findings.is_none(), "a pointer scan was started");
        assert!(app.hex.is_none(), "the hex view opened on the program's memory");
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(scans.load(Ordering::Relaxed), 0, "the program was scanned for pointers");
        assert_eq!(reads.load(Ordering::Relaxed), 0, "the program's memory was read");
    }

    fn app_with(ranges: &[(u64, u64, &str)]) -> App {
        let mut app = App::new(TargetSummary::default());
        for &(start, end, name) in ranges {
            let perms = Perms::parse("rw-p").unwrap();
            let name: Option<std::sync::Arc<str>> = (!name.is_empty()).then(|| name.into());
            let vma = Vma {
                start,
                end,
                perms,
                offset: 0,
                dev: (0, 0),
                inode: 0,
                kind: classify(perms, 0, name.as_deref()),
                name,
            };
            app.apply_live(Event::new(0, Source::ProcPoll, Body::map(vma)));
        }
        app
    }

    /// 16 cells of 4 KiB per row (64 KiB rows), 10 visible rows.
    fn fixed_grid(app: &mut App) {
        app.grid.fit = false;
        app.grid.bytes_per_cell = 4096;
        app.prepare_grid(16, 10);
    }

    #[test]
    fn cursor_starts_on_the_first_mapping_and_wraps_rows() {
        let mut app = app_with(&[(0x10000, 0x30000, "")]);
        fixed_grid(&mut app);
        assert_eq!(app.grid.cursor, Some(0x10000));
        app.handle_key(key(KeyCode::Left)); // already at the first cell
        assert_eq!(app.grid.cursor, Some(0x10000));
        for _ in 0..16 {
            app.handle_key(key(KeyCode::Right));
        }
        assert_eq!(app.grid.cursor, Some(0x20000), "wrapped to the next row");
        app.handle_key(key(KeyCode::Up));
        assert_eq!(app.grid.cursor, Some(0x10000));
    }

    #[test]
    fn vertical_moves_jump_over_folded_gaps() {
        let mut app = app_with(&[(0x10000, 0x20000, ""), (0x7f00_0000_0000, 0x7f00_0001_0000, "")]);
        fixed_grid(&mut app);
        app.handle_key(key(KeyCode::Right));
        app.handle_key(key(KeyCode::Down));
        assert_eq!(app.grid.cursor, Some(0x7f00_0000_1000), "same column, next row past the gap");
    }

    #[test]
    fn zoom_keeps_the_cursor_and_backspace_restores() {
        let mut app = app_with(&[(0x10000, 0x110000, "")]);
        app.grid.fit = false;
        app.grid.bytes_per_cell = 64 * 1024;
        app.prepare_grid(16, 10);
        app.jump_to(0x50000);
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.grid.bytes_per_cell, 16 * 1024);
        assert_eq!(app.grid.cursor, Some(0x50000));
        assert!(!app.grid.fit);
        app.handle_key(key(KeyCode::Backspace));
        assert_eq!(app.grid.bytes_per_cell, 64 * 1024);
        // Cannot zoom below the page size.
        app.grid.bytes_per_cell = 4096;
        app.handle_key(key(KeyCode::Char('+')));
        assert_eq!(app.grid.bytes_per_cell, 4096);
    }

    #[test]
    fn bracket_keys_visit_mappings_in_order() {
        let mut app = app_with(&[(0x10000, 0x11000, ""), (0x40000, 0x41000, ""), (0x90000, 0x91000, "")]);
        fixed_grid(&mut app);
        app.handle_key(key(KeyCode::Char(']')));
        assert_eq!(app.grid.cursor, Some(0x40000));
        app.handle_key(key(KeyCode::Char(']')));
        assert_eq!(app.grid.cursor, Some(0x90000));
        app.handle_key(key(KeyCode::Char('[')));
        assert_eq!(app.grid.cursor, Some(0x40000));
    }

    #[test]
    fn goto_accepts_addresses_and_names() {
        let mut app =
            app_with(&[(0x10000, 0x11000, "/usr/bin/x"), (0x7f00_0000_0000, 0x7f00_0000_1000, "/usr/lib/libc.so.6")]);
        fixed_grid(&mut app);
        for c in "g7f0000000000".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.grid.cursor, Some(0x7f00_0000_0000));
        for c in "gx".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.grid.cursor, Some(0x10000), "name search wraps around");
    }

    /// Two functions named `grow`, and one whose name only contains
    /// `mal`, in the program's executable.
    struct FakeSymbols;

    impl SymbolFinder for FakeSymbols {
        fn find(&self, name: &str, files: &[MappedFile]) -> mlv_core::symbols::SymbolSearch {
            use mlv_core::symbols::{FoundSymbol, SymbolKind, SymbolSearch};
            assert_eq!(files.len(), 1, "the executable, not the anonymous mapping");
            let at = |addr, name: &str| FoundSymbol {
                name: name.into(),
                addr,
                size: 16,
                kind: SymbolKind::Function,
                path: files[0].path.clone(),
            };
            match name {
                "grow" => SymbolSearch {
                    found: vec![at(0x12000, "Cache::grow()"), at(0x18000, "Pool::grow()")],
                    exact: true,
                    ..SymbolSearch::default()
                },
                "mal" => SymbolSearch { found: vec![at(0x14000, "malloc")], ..SymbolSearch::default() },
                _ => SymbolSearch::default(),
            }
        }
    }

    #[test]
    fn goto_finds_functions_by_name_and_n_goes_through_them() {
        let mut app = app_with(&[(0x10000, 0x20000, "/usr/bin/x"), (0x7f00_0000_0000, 0x7f00_0001_0000, "")]);
        // The executable is a file: an inode of its own.
        let mut exe = app.view().vma_at(0x10000).unwrap().clone();
        exe.inode = 42;
        app.apply_live(Event::new(1, Source::ProcPoll, Body::map(exe)));
        app = app.with_symbols(Arc::new(FakeSymbols));
        fixed_grid(&mut app);
        let type_in = |app: &mut App, text: &str| {
            for c in text.chars() {
                app.handle_key(key(KeyCode::Char(c)));
            }
            app.handle_key(key(KeyCode::Enter));
        };
        type_in(&mut app, "ggrow");
        assert_eq!(app.grid.cursor, Some(0x12000));
        assert!(app.status().unwrap().contains("function Cache::grow() (x, 16 B)"), "{:?}", app.status());
        app.handle_key(key(KeyCode::Char('n')));
        assert_eq!(app.grid.cursor, Some(0x18000), "n goes to the next one");
        type_in(&mut app, "gmal");
        assert_eq!(app.grid.cursor, Some(0x14000));
        assert!(app.status().unwrap().contains("these contain the name"), "{:?}", app.status());
        type_in(&mut app, "gnothing");
        assert!(app.status().unwrap().contains("no mapping, function or variable"), "{:?}", app.status());
    }

    #[test]
    fn zooming_in_after_goto_closes_in_on_the_address() {
        let mut app = app_with(&[(0x100000, 0x200000, "")]);
        fixed_grid(&mut app);
        app.grid.bytes_per_cell = 256 * 1024;
        for c in "g1234f0".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.grid.cursor, Some(0x100000), "the cell holding the address");
        app.handle_key(key(KeyCode::Char('+')));
        assert_eq!(app.grid.cursor, Some(0x120000), "64 KiB cells: the one holding it, not the first");
        app.handle_key(key(KeyCode::Char('+')));
        assert_eq!(app.grid.cursor, Some(0x120000), "16 KiB cells: 0x1234f0 is in the first");
        app.handle_key(key(KeyCode::Char('+')));
        assert_eq!(app.grid.cursor, Some(0x123000));
        // Moved away, the cursor zooms around itself again.
        app.handle_key(key(KeyCode::Right));
        app.handle_key(key(KeyCode::Char('+')));
        assert_eq!(app.grid.cursor, Some(0x124000));
    }

    #[test]
    fn z_fits_the_first_mapping_of_a_cell_that_starts_before_it() {
        let mut app = app_with(&[(0x101000, 0x102000, "/usr/bin/x")]);
        fixed_grid(&mut app);
        app.grid.bytes_per_cell = 64 * 1024;
        app.jump_to(0x101000);
        assert_eq!(app.grid.cursor, Some(0x100000), "the cell starts before the mapping");
        app.handle_key(key(KeyCode::Char('Z')));
        assert_eq!(app.grid.cursor, Some(0x101000), "the mapping fits the screen");
        assert!(app.grid.bytes_per_cell < 64 * 1024);
    }

    #[test]
    fn granularity_prompt_requires_a_power_of_two() {
        let mut app = app_with(&[(0x10000, 0x110000, "")]);
        fixed_grid(&mut app);
        for c in "=16K".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.grid.bytes_per_cell, 16 * 1024);
        for c in "=12K".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.grid.bytes_per_cell, 16 * 1024);
        assert!(app.status().unwrap().contains("power of two"));
    }

    #[test]
    fn hilbert_cursor_moves_spatially_and_round_trips() {
        let mut app = app_with(&[(0x0, 0x100000, "")]);
        app.grid.hilbert = true;
        fixed_grid(&mut app);
        // 16 columns, 8x8 tiles: two tiles per band. The first cell is the
        // top-left corner; one step down stays in the first column.
        assert_eq!(app.grid.cursor, Some(0));
        app.handle_key(key(KeyCode::Down));
        let geom = app.geometry();
        assert_eq!(geom.position(app.grid.cursor.unwrap()), (0, 1));
        // Walk across the band and back.
        for _ in 0..15 {
            app.handle_key(key(KeyCode::Right));
        }
        assert_eq!(geom.position(app.grid.cursor.unwrap()), (15, 1));
        for _ in 0..15 {
            app.handle_key(key(KeyCode::Left));
        }
        assert_eq!(geom.position(app.grid.cursor.unwrap()), (0, 1));
    }

    #[test]
    fn dense_mode_pairs_rows_but_not_gaps() {
        let mut app = app_with(&[(0x10000, 0x30000, ""), (0x7f00_0000_0000, 0x7f00_0003_0000, "")]);
        app.grid.dense = true;
        let layout = {
            fixed_grid(&mut app);
            app.layout()
        };
        // Lines: row, row, gap, row, row, row.
        let rows = screen_rows(&layout, 0, 10, true);
        assert_eq!(rows[0], ScreenRow { first: 0, second: Some(1) });
        assert_eq!(rows[1], ScreenRow { first: 2, second: None }, "the gap stands alone");
        assert_eq!(rows[2], ScreenRow { first: 3, second: Some(4) });
        assert_eq!(rows[3], ScreenRow { first: 5, second: None });
    }

    struct FakeMemory(std::collections::HashMap<u64, u64>);

    impl MemoryReader for FakeMemory {
        fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
            let v = self.0.get(&addr).copied().unwrap_or(0);
            buf.copy_from_slice(&v.to_le_bytes()[..buf.len()]);
            Ok(buf.len())
        }
    }

    #[test]
    fn hex_view_follows_pointers_only_on_resident_pages() {
        use mlv_core::pages::PageRun;
        let mut app = app_with(&[(0x10000, 0x12000, ""), (0x50000, 0x51000, "")]);
        app.memory = Some(Box::new(FakeMemory([(0x10008, 0x50010)].into())));
        fixed_grid(&mut app);
        let present = PageFlags(PageFlags::PRESENT);
        let runs = vec![PageRun { start: 0x10000, end: 0x11000, flags: present }];
        app.apply_live(Event::new(1, Source::PageScan, Body::PageRuns { start: 0x10000, end: 0x12000, runs }));
        app.handle_key(key(KeyCode::Char('x')));
        assert_eq!(app.hex.as_ref().unwrap().cursor, 0x10000);
        app.handle_key(key(KeyCode::Right));
        app.handle_key(key(KeyCode::Char('f')));
        assert_eq!(app.hex.as_ref().unwrap().cursor, 0x50010, "followed the pointer");
        // The target page was never scanned as resident: it is not read.
        assert!(app.hex_word().is_err());
        app.handle_key(key(KeyCode::Backspace));
        assert_eq!(app.hex.as_ref().unwrap().cursor, 0x10008);
        app.handle_key(key(KeyCode::Esc));
        assert!(app.hex.is_none());
        assert_eq!(app.grid.cursor, Some(0x10000));
    }

    #[test]
    fn focus_follows_the_visible_rows() {
        let mut app = app_with(&[(0x10000, 0x30000, "")]);
        let focus = Arc::new(Focus::default());
        app.focus = Some(focus.clone());
        fixed_grid(&mut app);
        assert_eq!(focus.get(), Some((0x10000, 0x30000)));
    }

    #[test]
    fn pause_without_a_recording_freezes_the_view() {
        let mut app = app_with(&[]);
        app.handle_key(key(KeyCode::Char(' ')));
        let perms = Perms::parse("rw-p").unwrap();
        let vma = Vma {
            start: 0x1000,
            end: 0x2000,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: classify(perms, 0, None),
        };
        app.ingest(Message::Events(vec![Event::new(0, Source::ProcPoll, Body::map(vma))]));
        assert_eq!(app.view().vma_count(), 0, "the frozen view does not change");
        assert_eq!(app.live().vma_count(), 1, "but the live model does");
        app.handle_key(key(KeyCode::Char(' ')));
        assert_eq!(app.view().vma_count(), 1);
    }

    /// `A` asks the walker for a walk of the whole heap and `W` for one within
    /// its budget, and a walk that left a part out because it did not fit says
    /// which part and why, and that `A` walks it. Through serve, whose viewers
    /// can ask only for walks within its budget, `A` says so and asks for
    /// nothing.
    #[test]
    fn a_walks_the_whole_heap_and_a_walk_that_did_not_fit_says_so() {
        use mlv_core::walk::HeapWalk;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let mut app = app_with(&[(0x10000, 0x30000, "")]).with_heap_walker(tx, true);
        app.handle_key(key(KeyCode::Char('A')));
        assert_eq!(rx.try_recv(), Ok(WalkBound::Whole));
        app.handle_key(key(KeyCode::Char('W')));
        assert_eq!(rx.try_recv(), Ok(WalkBound::Budget));
        let part = format!(
            "main arena: {DOES_NOT_FIT} the 100 ms the walk may stop the program for: the time ran out at 0x10000"
        );
        let walk = HeapWalk { skipped: vec![part.clone()], stopped_ns: 52_000_000, ..HeapWalk::default() };
        app.ingest(Message::Events(vec![Event::new(1, Source::Walker, Body::HeapWalk(Arc::new(walk)))]));
        let status = &app.status.as_ref().expect("the walk is announced").0;
        assert!(status.contains("threads stopped 52.0 ms"), "{status}");
        assert!(status.contains(&part) && status.contains("A walks the whole heap"), "{status}");
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let mut viewer = app_with(&[(0x10000, 0x30000, "")]).with_heap_walker(tx, false);
        viewer.handle_key(key(KeyCode::Char('A')));
        assert!(rx.try_recv().is_err(), "a viewer asked serve for a walk of the whole heap");
        let status = &viewer.status.as_ref().expect("A is answered").0;
        assert!(status.contains("not possible through serve"), "{status}");
    }
}
