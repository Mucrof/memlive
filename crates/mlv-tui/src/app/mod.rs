//! Application state and input handling, independent of drawing.
//!
//! [`App`] holds the state of one process's interface. This module builds
//! it, applies what the collectors send ([`App::ingest`]) and keeps the
//! status line. The rest of its methods are in modules by subject:
//!
//! - `playback`: time, from the present to a moment of the recording.
//! - `again`: what of all this goes on in the next run of the program.
//! - `corefile`: what the keys do in a session opened from a core file.
//! - `contents`: the search for contents of memory, and its hits.
//! - `grid`: the map's place and scale, selections, jumps and search.
//! - `packed`: the same of the map's other view, of the memory in RAM alone.
//! - `help`: the Help tab.
//! - `hex`: the hex view.
//! - `jobs`: work done beside the interface, whose results it polls for.
//! - `keys`: the keys.
//! - `copy`: what `y` hands to other programs.
//! - `mouse`: the mouse.
//! - `names`: the functions and variables under the cursor.
//! - `ramview`: the RAM of the computer.
//! - `ripples`: what a block points to, which `O` lights up step by step.
//! - `tabs`: what the tables of the tabs list.
//! - `trail`: what `Esc` does: it ends what is open, and then goes back.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender};
use std::time::{Duration, Instant};

use mlv_core::computer::Board;
use mlv_core::contents::CaptureRequest;
use mlv_core::focus::Focus;
use mlv_core::leaks::moment::HeapAsks;
use mlv_core::memory::MemoryReader;
use mlv_core::pointers::PointerScanner;
use mlv_core::ripples::RippleReader;
use mlv_core::search::{ContentSearcher, Pattern};
use mlv_core::symbols::SymbolFinder;
use mlv_core::units::parse_size;
use mlv_core::walk::WalkBound;
use mlv_core::{Body, Event, Message, Model};
use mlv_format::Player;
use ratatui::crossterm::event::KeyEvent;

use crate::coreview::CoreView;
use crate::describe::{code_behind, describe};
use crate::eventfilter::EventFilter;
use crate::flashes::Flashes;
use crate::heapview::{self, Baseline, SiteSort, Solo};
use crate::history::{Mode, RecordingInfo, Sample, Timeline, Watch};
use crate::legend::LegendMemory;
use crate::lists::{Chosen, Lists};
use crate::palette::{ColorMode, KeyedHues, detect_truecolor};
use crate::ramview::RamView;
use crate::ripple::Ripple;
use crate::spots::{Spot, Spots};
use crate::timeview::TimeView;

mod again;
mod contents;
mod copy;
mod corefile;
mod delay;
mod exit_scan;
mod grid;
mod help;
mod hex;
mod jobs;
pub(crate) mod keepers;
mod keys;
pub(crate) mod mouse;
pub(crate) mod names;
mod packed;
mod place;
mod playback;
mod ramview;
mod ripples;
mod save;
mod screen;
mod tabs;
#[cfg(test)]
mod tests;
mod trail;

pub use again::Look;
pub use contents::ContentSearch;
pub(crate) use contents::{NOT_IN_THE_CORE_FILE, not_searched, parts_shown};
pub use copy::Offer;
pub(crate) use grid::FIT_MIN_BYTES_PER_CELL;
pub use grid::{
    GridHits, GridState, HILBERT_SIDE, LandedOn, Landing, ScreenRow, ZOOM_FACTOR, ZOOM_STOPS, screen_rows, stop_name,
};
pub(crate) use grid::{zoomed_in, zoomed_out};
pub use help::HelpTab;
pub use hex::{HEX_ROW_BYTES, HexSource, HexState, hex_top_limit, read_resident};
pub use jobs::{BiographyNews, BiographyState, BiographyView, FindingsKind, FindingsState, FindingsView, Found};
pub use keepers::{KeptBlocks, KeptThen};
pub use keys::BIG_STEP;
pub use screen::TakenScreen;
pub use tabs::{EventsTab, HeapTab, InspectorView, MappingsTab, SitesTab, SortKey, ThreadsTab};
pub(crate) use tabs::{Order, SitesThing};
pub(crate) use trail::{EscDoes, Trail};

/// What a message can tell the keys of: the tab, whether the full-screen timeline or the
/// view of the RAM is over it, and the site whose call paths are listed.
type Opened = (Tab, [bool; 2], Option<String>);

/// How long a message stays on the status line: 4 seconds, and one more for every 15
/// letters beyond 40. So there is time to read it, and to copy a command that it names.
fn time_to_read(message: &str) -> Duration {
    let more = message.chars().count().saturating_sub(40) as u32;
    Duration::from_secs(4) + Duration::from_secs(more.into()) / 15
}

/// What a frame does with the map tab's body: the map, or the hex view in
/// its place. Drawing it is most of a frame's work; a frame for what lies
/// around it alone (a clock's next second, a message's expiry, a sample the
/// header or the inspector shows) need not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BodyPlan {
    /// Draw it.
    #[default]
    Draw,
    /// Draw it, and keep it for a frame that changes nothing in it.
    DrawAndKeep,
    /// Copy it from the frame that kept it last, if the space is the same:
    /// nothing it shows changed since.
    Reuse,
}

/// How often the loop comes back to work done beside the interface while it
/// is under way (a pointer scan, a biography, the samples of a replay, a
/// child's session starting), and to playback: a frame's time.
pub const BUSY_POLL: Duration = Duration::from_millis(33);

/// How long a mode of heat or sharing must be shown before its collector
/// starts. Pressing `c` on the way to another mode passes through them, and
/// the collector of recent writes costs the program a page fault for each
/// page it writes after each clearing of the soft-dirty bits.
const HEAT_SETTLE: Duration = Duration::from_millis(500);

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
    /// The boot of that machine, as its kernel names it, for the same; empty
    /// where it is not known.
    pub boot: String,
}

impl TargetSummary {
    /// The process as a title names it: by its name alone where a recording
    /// lost its beginning, which says the process ID.
    pub fn titled(&self) -> String {
        match self.pid {
            0 => self.name.clone(),
            pid => format!("{} (pid {pid})", self.name),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Map,
    Mappings,
    Sites,
    Threads,
    Events,
    /// What malloc has from the system.
    Heap,
    Help,
}

impl Tab {
    pub const ALL: [Tab; 7] = [Tab::Map, Tab::Mappings, Tab::Sites, Tab::Threads, Tab::Events, Tab::Heap, Tab::Help];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Map => "Map",
            Tab::Mappings => "Mappings",
            Tab::Sites => "Sites",
            Tab::Threads => "Threads",
            Tab::Events => "Events",
            Tab::Heap => "Heap",
            Tab::Help => "Help",
        }
    }

    /// The title on a tab line too narrow for every whole one.
    pub fn short_title(self) -> &'static str {
        match self {
            Tab::Mappings => "Maps",
            Tab::Sites => "Site",
            Tab::Threads => "Thr",
            Tab::Events => "Ev",
            Tab::Map | Tab::Heap | Tab::Help => self.title(),
        }
    }

    fn index(self) -> usize {
        Tab::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }

    /// The digit that shows it, which its title begins with.
    pub(crate) fn digit(self) -> char {
        char::from(b'1' + self.index() as u8)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromptKind {
    Goto,
    Granularity,
    Search,
    /// The filter of the Events tab (`f` there).
    EventFilter,
    /// What to look for in the help (`/` there), which shows what fits meanwhile.
    Help,
    /// The name of a copy of the recording (Ctrl+S).
    Save,
    /// The name of a file for this screen (`S`).
    Screen(Box<TakenScreen>),
    /// Which of these to copy (`y`): a key answers, and nothing is typed.
    Copy(Vec<Offer>),
    /// Whether to end the program of this name and start it again (`Ctrl+R`). A key
    /// answers, which is none of the session's own (see [`App::take_key`]).
    Again(String),
}

/// What `/` looks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Query {
    /// Blocks (and pool blocks) of `lo..=hi` bytes.
    Size { lo: u64, hi: u64 },
    /// Blocks a thread allocated, and its stack.
    Thread(u32),
    /// Places found once and for all, `(address, length, what)`, the best
    /// match first: the functions and variables `g` found by name.
    Places(Vec<(u64, u64, String)>),
    /// Blocks whose site, and pool blocks whose pool, and mappings whose
    /// name contain this (lowercase).
    Text(String),
    /// Contents of memory, looked for beside the interface: its hits are in
    /// [`App::marked_contents`]'s search.
    Contents(Pattern),
}

impl Query {
    /// `size 1K-4K`, `>1M`, `<64`, `tid 1234`, or text.
    pub fn parse(input: &str) -> Result<Query, String> {
        let input = input.trim();
        let size = |s: &str| parse_size(s.trim()).ok_or_else(|| format!("{s} is not a size"));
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
                return n.trim().parse().map(Query::Thread).map_err(|_| format!("{n} is not a thread id"));
            }
        }
        if input.is_empty() {
            return Err("there is nothing to search for".into());
        }
        Ok(Query::Text(input.to_lowercase()))
    }
}

/// The search of `/`, which `n` and `N` move through.
#[derive(Clone, Debug)]
pub struct Search {
    pub query: Query,
    pub text: String,
    /// Which match was shown last. [`Query::Places`] have an order of their own,
    /// which `n` and `N` follow wherever the cursor is.
    shown: Option<usize>,
}

impl Search {
    fn new(query: Query, text: &str) -> Search {
        Search { query, text: text.trim().to_string(), shown: None }
    }
}

#[derive(Clone, Debug)]
pub struct Prompt {
    pub kind: PromptKind,
    pub input: String,
}

impl Prompt {
    /// Whether something is typed into it: one key answers the questions of `y` and
    /// `Ctrl+R`.
    pub(crate) fn takes_text(&self) -> bool {
        !matches!(self.kind, PromptKind::Copy(_) | PromptKind::Again(_))
    }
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
    pub(crate) walk_whole: bool,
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
    /// The names of the files under the cursor (see [`App::named`]).
    names: names::Names,
    /// The result of a pointer scan shown in the Events tab, while one is
    /// open.
    pub findings: Option<FindingsView>,
    /// The blocks the latest leak scan found unreachable, `(address, birth
    /// time)`, for the Sites tab's leaked column; a block counts as long as
    /// it lives.
    pub leaks: Option<(u64, Vec<(u64, u64)>)>,
    /// What kept the other blocks alive then.
    pub kept: Option<KeptThen>,
    /// What a leak scan asks of the present, which goes by the blocks of the
    /// moment it stopped the program at.
    heap_asks: HeapAsks,
    /// The copy made at the program's exit, while a thread looks through it
    /// for leaks, and what it held, until the stream brings it back.
    judging: Option<Receiver<Event>>,
    judged: Option<Arc<mlv_core::leaks::ExitScan>>,
    /// The minimap of the whole address space under the inspector, toggled with
    /// `M`.
    pub minimap: bool,
    /// The minimap's image, where the terminal shows images.
    pub minimap_image: crate::graphics::MinimapImage,
    /// The latest search (`/`), which `n` and `N` move through.
    pub search: Option<Search>,
    /// Looks for contents in the program's memory, or its core file's, when
    /// this session can read it.
    pub searcher: Option<Arc<dyn ContentSearcher>>,
    /// The latest search for contents, under way or done.
    contents: Option<ContentSearch>,
    /// Where a range selection (`v`) started: it reaches from this cell to
    /// the cursor's, both included.
    pub selection: Option<u64>,
    /// Where the map drew its cells, for the mouse.
    pub grid_hits: Option<GridHits>,
    /// Which of their rows the tabs' lists show.
    pub(crate) lists: std::cell::RefCell<Lists>,
    /// The map's layout and the overview's granularity, kept while what
    /// they come from stays the same.
    layouts: std::cell::RefCell<grid::LayoutMemo>,
    /// The same of the view that shows only the memory in RAM (`U`).
    packed: std::cell::RefCell<packed::PackedMemo>,
    /// Where the screen takes clicks, as drawn last.
    pub(crate) spots: std::cell::RefCell<Spots>,
    /// What the mouse did last.
    pointer: mouse::Pointer,
    /// The address range the map shows, as last drawn.
    pub shown: std::cell::Cell<Option<(u64, u64)>>,
    /// Time of the latest heap walk the status line announced.
    walk_announced: Option<u64>,
    /// True when replaying a file: there is no present to return to.
    pub replay: bool,
    /// Of a session opened from a core file: what the file says besides the
    /// model. Its one moment never changes.
    pub core: Option<CoreView>,
    /// Nothing more will arrive: the collectors are gone (`memlive serve`
    /// went away) while the program may still run. A live view then says
    /// so instead of LIVE.
    pub stream_ended: bool,
    /// How late the events come (see [`App::late`]).
    delay: delay::Delay,
    pub timeline: Timeline,
    /// The full-screen timeline, while it is open (`t`).
    pub time_view: Option<TimeView>,
    /// The RAM of the computer, while it is shown (`r`), and where a thread draws
    /// it, if this session has one.
    pub ram_view: Option<RamView>,
    computer: Option<Arc<Board>>,
    /// While paused, the timeline holds still too (`T`): it stops growing
    /// and stops counting the seconds behind live. Off, it grows to the
    /// present, as by default.
    pub hold_timeline: bool,
    /// The kernel keeps soft-dirty bits, which write heat needs (arm64 kernels
    /// do not); without them `c` skips it.
    write_heat: bool,
    /// The kernel tells memlive which pages were used (it needs root); without
    /// that, `c` skips it too.
    access_heat: bool,
    /// The color mode as `sync_focus` last saw it, and since when.
    mode_seen: std::cell::Cell<Option<(ColorMode, Instant)>>,
    /// The present when the view stopped following it, where a held
    /// timeline ends.
    held_at: Option<u64>,
    /// When several processes share one clock: the latest present among them,
    /// where every one's timeline ends; zero otherwise. A child that exited, or
    /// whose recording ends earlier, still draws the span of the others.
    pub shared_end: u64,
    /// When several processes share one clock: the present of one of them
    /// moves with time, and so `shared_end`.
    pub shared_moves: bool,
    /// Samples of a replayed recording's model, for its curves, read in a
    /// thread of their own (see [`crate::history::sample_recording`]).
    samples: Option<Receiver<Sample>>,
    pub watch: Option<Watch>,
    /// What changed lately in the model shown, while `grid.flashes` is on.
    pub flashes: Flashes,
    pub prompt: Option<Prompt>,
    /// What `y` copied, until the loop hands it to the terminal.
    copied: Option<String>,
    status: Option<(String, Instant)>,
    /// What was open when the message on the status line told the keys for it (see
    /// [`App::say_keys`]).
    told_of: Option<Opened>,
    /// Messages stay on the status line until the next key at least, rather
    /// than for a few seconds: a tour's hint may speak of one, however long it
    /// is read.
    pub(crate) hold_messages: bool,
    /// No key was pressed since the message shown came, and it is held.
    held: bool,
    /// The time of the latest wrong free said on the status line.
    error_announced_ns: u64,
    /// Where keyframes go when the recorder keeps no model, and the model when
    /// the session ends, for a recording that is kept.
    keyframes: Option<std::sync::mpsc::Sender<mlv_format::FromViewer>>,
    /// Where Ctrl+S asks the recorder for a copy of what it keeps, the copy
    /// being written, and what the copies written hold, for the report at
    /// exit.
    saver: Option<std::sync::mpsc::Sender<mlv_format::SaveRequest>>,
    saving: Option<save::Saving>,
    saved: Vec<String>,
    /// The messages of the session's ledger read so far: once Help shows them,
    /// they are.
    pub messages_read: u64,
    /// In a replay, the recording's ledger as of its end.
    end_ledger: Option<mlv_core::Ledger>,
    /// The session's ledger when its model was handed over to the
    /// recording, at the end.
    exit_ledger: Option<mlv_core::Ledger>,
    /// What the program's heap held when the model was handed over, or in a
    /// replay, as of the recording's end.
    exit_heap: Option<crate::heap_end::HeapEnd>,
    /// Where each message goes as it comes (`--log FILE`).
    log: Option<crate::messages::MessageLog>,
    /// The user quit: the collectors are stopping.
    pub stopping: bool,
    /// It was memlive that ended the program.
    pub(crate) ended_by_memlive: bool,
    /// Counts changes to what is shown that come neither from the model
    /// shown nor from a key: a message on the status line, the stream's end.
    changes: u64,
    /// Counts the events applied to the present that are drawn at once: all
    /// but the samples collectors send every second or two (see
    /// [`drawn_soon`]), which the next frame shows.
    prompt_events: u64,
    /// When the frame drawn last goes stale by itself, as time passes: a
    /// flash that fades, a cell's next step of heat or age. Drawing sets it
    /// (see [`App::redraw_by`]).
    redraw_at: std::cell::Cell<Option<Instant>>,
    /// The same for what lies around the map tab's body: a clock's next
    /// second, a message that expires, a color the legend lets go (see
    /// [`App::chrome_by`]).
    chrome_at: std::cell::Cell<Option<Instant>>,
    /// What the next frame does with the map tab's body; the loop decides.
    pub body_plan: std::cell::Cell<BodyPlan>,
    /// The map tab's body as the frame that kept it drew it, with where,
    /// and what it drew, for the legend and the inspector beside it.
    pub(crate) kept_body: std::cell::RefCell<Option<(ratatui::buffer::Buffer, crate::paint::Seen)>>,
    /// memlive's own CPU and memory, as last measured (see
    /// [`crate::footprint`]); nothing outside the interface's loop.
    pub footprint: crate::footprint::Footprint,
    /// The session is shown through `memlive serve`, whose process runs the
    /// collectors: memlive's footprint shown here is the viewer's.
    pub served: bool,
    /// This kernel does not say when it skips one of memlive's eBPF programs.
    pub untold_skips: bool,
    pub mappings: MappingsTab,
    pub threads: ThreadsTab,
    pub sites: SitesTab,
    pub heap: HeapTab,
    /// The whole inspector over the map, while it is open (`e`).
    pub inspector: InspectorView,
    /// The block of the cursor's cell whose call stack the inspector shows
    /// (`i` steps through them): the cell's address and the block's index
    /// among [`heapview::cell_blocks`].
    pub picked: Option<(u64, usize)>,
    /// Solo mode: only this site's or thread's blocks are colored.
    pub solo: Option<Solo>,
    /// Follows the program's pointers, or those in its core file, when this session
    /// can read its memory.
    ripple_reader: Option<Arc<dyn RippleReader>>,
    /// What `O` lights up on the map (see [`App::ripple_shown`]).
    ripple: Option<Ripple>,
    /// The baseline of the diff mode.
    pub diff: Option<Baseline>,
    /// Allocation calls per second (allocations plus frees), measured over
    /// the last second of the present: each costs the target a uprobe.
    pub heap_rate: f64,
    rate_sample: Option<(Instant, u64)>,
    pub events: EventsTab,
    pub help: HelpTab,
    /// A key that Enter in the help asked for and that is not the session's own
    /// (see [`App::take_key`]).
    not_mine: Option<KeyEvent>,
    /// Where `Esc` goes back to.
    trail: Trail,
    /// Where the cursor was in the last run of the program, for it to go there.
    sought: Option<again::Sought>,
    /// The program has ended, and `Ctrl+R` starts it again: the last line says so.
    pub(crate) offers_again: bool,
    /// The hex view, when open (it replaces the grid on the Map tab).
    pub hex: Option<HexState>,
    /// A frame is drawn for a file: the hex view leaves out the bytes a
    /// recording kept (see [`App::leave_out_kept`]).
    leaving_out_kept: bool,
    /// When the next frame is shown, where that is not when it is drawn: in a
    /// cast (see [`App::now`]).
    pub(crate) shown_at: Option<Instant>,
    /// Why the recording could not be read, the first time it could not.
    unreadable: Option<String>,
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
    /// This is the session of a child that had ended when memlive came to
    /// follow it: it holds only what was traced from the child's fork. Its
    /// pid may name another process by then, so nothing reads it.
    pub traced_only: bool,
    pub quit: bool,
    /// Ctrl+L asked for a frame that draws every cell (see
    /// [`App::take_repaint`]).
    repaint: bool,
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
            names: Default::default(),
            findings: None,
            leaks: None,
            kept: None,
            heap_asks: HeapAsks::default(),
            judging: None,
            judged: None,
            minimap: false,
            minimap_image: Default::default(),
            search: None,
            searcher: None,
            contents: None,
            selection: None,
            grid_hits: None,
            lists: Default::default(),
            layouts: Default::default(),
            packed: Default::default(),
            spots: Default::default(),
            pointer: Default::default(),
            shown: std::cell::Cell::new(None),
            walk_announced: None,
            replay: false,
            core: None,
            stream_ended: false,
            delay: Default::default(),
            timeline: Timeline::default(),
            time_view: None,
            ram_view: None,
            computer: None,
            hold_timeline: false,
            write_heat: true,
            access_heat: true,
            mode_seen: std::cell::Cell::new(None),
            held_at: None,
            shared_end: 0,
            shared_moves: false,
            samples: None,
            watch: None,
            flashes: Flashes::default(),
            prompt: None,
            copied: None,
            status: None,
            told_of: None,
            hold_messages: false,
            held: false,
            error_announced_ns: 0,
            keyframes: None,
            saver: None,
            saving: None,
            saved: Vec::new(),
            messages_read: 0,
            end_ledger: None,
            exit_ledger: None,
            exit_heap: None,
            log: None,
            stopping: false,
            ended_by_memlive: false,
            changes: 0,
            prompt_events: 0,
            redraw_at: std::cell::Cell::new(None),
            chrome_at: std::cell::Cell::new(None),
            body_plan: Default::default(),
            kept_body: Default::default(),
            footprint: Default::default(),
            served: false,
            untold_skips: false,
            mappings: MappingsTab { selected: 0, chosen: Chosen::default(), sort: SortKey::Address },
            threads: ThreadsTab {
                selected: 0,
                chosen: Chosen::default(),
                in_stack: None,
                registers: false,
                arenas: Default::default(),
            },
            sites: SitesTab { selected: 0, chosen: Chosen::default(), sort: SiteSort::Live, open: None },
            heap: HeapTab { selected: 0, chosen: Chosen::default(), arenas: Default::default() },
            inspector: InspectorView::default(),
            picked: None,
            solo: None,
            ripple_reader: None,
            ripple: None,
            diff: None,
            heap_rate: 0.0,
            rate_sample: None,
            events: EventsTab { scroll: 0, filter: EventFilter::default() },
            help: HelpTab::default(),
            not_mine: None,
            trail: Trail::default(),
            sought: None,
            offers_again: false,
            hex: None,
            leaving_out_kept: false,
            shown_at: None,
            unreadable: None,
            memory: None,
            focus: None,
            fork_copies: None,
            forks: Vec::new(),
            from_fork: false,
            traced_only: false,
            quit: false,
            repaint: false,
        }
    }

    /// Whether the next frame has to draw every cell, once: Ctrl+L asks for it
    /// after another program wrote on the screen. A terminal that is cleared
    /// drops the minimap's image too, which is then sent again.
    pub(crate) fn take_repaint(&mut self) -> bool {
        let asked = std::mem::take(&mut self.repaint);
        if asked {
            self.minimap_image = Default::default();
        }
        asked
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
        if let Some((t, info)) = model.end() {
            self.timeline.end_at(t, info);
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

    /// Each message goes to `log` too, as it comes (`--log FILE`).
    pub fn with_log(mut self, log: crate::messages::MessageLog) -> App {
        self.log = Some(log);
        self
    }

    /// The clock the collectors stamp events with (CLOCK_MONOTONIC).
    pub fn with_clock(mut self, clock: impl Fn() -> u64 + 'static) -> App {
        self.clock = Some(Box::new(clock));
        self
    }

    /// What the clock that events are stamped with shows, where there is one:
    /// that of the machine they come from.
    pub fn now_ns(&self) -> Option<u64> {
        self.clock.as_ref().map(|clock| clock())
    }

    /// Whether the kernel tells memlive which pages the program writes (soft-dirty
    /// bits), and which ones it uses. `c` offers only what it tells.
    pub fn with_heat(mut self, writes: bool, accesses: bool) -> App {
        (self.write_heat, self.access_heat) = (writes, accesses);
        self
    }

    /// Live rewind: `player` reads the recording that `recording` describes.
    pub fn with_recording(mut self, player: Player, recording: RecordingInfo, marks: SyncSender<Message>) -> App {
        self.player = Some(player);
        self.recording = Some(recording);
        self.marks_tx = Some(marks);
        self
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

    /// The present, whatever is shown.
    pub fn live(&self) -> &Model {
        &self.live
    }

    /// Applies an event to the present without going through `ingest`
    /// (benchmarks and tests).
    pub fn apply_live(&mut self, event: Event) {
        self.live.apply(event);
    }

    /// Makes the recording's keyframes from this session's model, for a
    /// recorder that keeps none.
    pub fn with_keyframes(mut self, tx: std::sync::mpsc::Sender<mlv_format::FromViewer>) -> App {
        self.keyframes = Some(tx);
        self
    }

    /// Ctrl+S saves what the recording keeps through `saver`, the
    /// recorder's (see [`mlv_format::Recorder::saver`]).
    pub fn with_saver(mut self, saver: std::sync::mpsc::Sender<mlv_format::SaveRequest>) -> App {
        self.saver = Some(saver);
        self
    }

    /// The session ends. A recording that is kept and whose keyframes this
    /// interface makes goes on after it, until the collectors stop: its
    /// recorder is told, passes nothing more on, and waits for
    /// [`App::hand_over`]. True if there is one to hand over to.
    pub fn leave(&mut self) -> bool {
        self.finish_judging();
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
        // The session's start stays: the report at exit counts the times of
        // its messages from it (see `App::end`).
        self.timeline.start = timeline.start;
        // Not the recording's: marks kept for this session only, which are
        // no events, and the origin of a clock shared with other processes,
        // which a replay sets for itself.
        timeline.marks.retain(|m| !m.session);
        timeline.origin = None;
        // The copy of the program's memory may have come with the last of
        // the stream.
        self.finish_judging();
        self.exit_ledger = Some(self.live.ledger().clone());
        self.exit_heap = self.heap_at_end(&timeline);
        let model = Box::new(std::mem::take(&mut self.live));
        let summary = crate::history::summarizer_from(timeline, model.site_rule().clone());
        let _ = tx.send(mlv_format::FromViewer::Model(model, summary));
        // The recorder goes on now, and what the interface found goes into
        // the recording after the events its model has.
        let rest = std::mem::take(&mut self.outbox);
        if let Some(stream) = self.marks_tx.as_ref().filter(|_| !rest.is_empty()) {
            let _ = stream.send(Message::Events(rest));
        }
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
                if let (Some(now), Some(latest)) = (&self.clock, events.iter().map(|e| e.ts_ns).max()) {
                    self.delay.comes(now(), latest);
                }
                let asked = self.heap_asks.any();
                let mut names = false;
                for e in events {
                    names |= matches!(e.body, Body::StackNames { .. });
                    self.timeline.observe(&e);
                    // A fork reported for the first time, of a child that
                    // starts as a copy of this process.
                    let fork = match &e.body {
                        Body::Fork { child, .. }
                            if self.fork_copies.as_ref().is_some_and(|copies| copies(*child))
                                && !self.live.children().lists(*child) =>
                        {
                            Some(*child)
                        }
                        _ => None,
                    };
                    if self.grid.flashes && self.following() {
                        self.flashes.observe(&self.live, &e);
                    }
                    let said = self.message_of(&e);
                    if !drawn_soon(&e.body) {
                        self.prompt_events += 1;
                    }
                    if asked {
                        self.heap_asks.before(e.ts_ns, self.live.heap());
                    }
                    // A change of the watched cell, told while the model still
                    // has the block that is freed.
                    let watched = self.watch.as_ref().filter(|w| self.following() && w.touches(&e));
                    let change =
                        watched.map(|_| describe(&e, &self.live, &|stack| code_behind(&e, stack, &[&self.live])));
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
                        Body::Warning { text, .. } if text.ends_with(mlv_core::NOTHING_MORE) => self.end_stream(),
                        Body::Contents(c) => self.announce_capture(c),
                        Body::ExitScan(_) => self.exit_scanned(&e),
                        _ => {}
                    }
                    self.timeline.heap_of(&self.live);
                    if e.ts_ns >= self.timeline.next_sample_ns {
                        self.timeline.add(Sample::of(&self.live, e.ts_ns));
                    }
                    // While following the present, a change to the watched
                    // cell is announced; playback of the past stops on it
                    // instead (see `tick`).
                    if let Some(change) = change
                        && let Some(w) = self.watch.as_mut()
                        && w.check(&self.live, &e)
                    {
                        self.set_status(format!("the watched cell changed: {change}"));
                    }
                }
                if names {
                    self.name_shown();
                }
                self.announce_errors();
            }
            Message::Warning(w) => {
                // A mark asked for with `X`, or one serve could not take,
                // that will not come.
                if w.starts_with(mlv_core::contents::NOT_KEPT) || w.starts_with(mlv_core::MARK_NOT_SET) {
                    self.marks_pending = self.marks_pending.saturating_sub(1);
                }
                if w.ends_with(mlv_core::NOTHING_MORE) {
                    self.end_stream();
                }
                self.set_status(format!("warning: {w}"));
            }
        }
        self.announce_walk();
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

    /// Advances playback by `elapsed` wall time. Returns true if the view
    /// changed and needs drawing.
    pub fn tick(&mut self, elapsed: Duration) -> bool {
        self.flush_outbox();
        self.heap_asks.settle(self.live.heap());
        let read =
            self.poll_biography() | self.poll_findings() | self.poll_samples() | self.poll_save() | self.poll_judged();
        let read = read | self.poll_contents() | self.tick_ripple(elapsed) | self.open_bytes_again();
        self.tick_names();
        // A wrong free settles with time even when no event follows it, as
        // when glibc ends the program on a double free.
        self.announce_errors();
        self.tick_playback(elapsed) || read
    }

    /// The moment wrong frees are settled at: the present while the process
    /// lives, which goes on with the clock when it stops reporting; once it has
    /// exited, or nothing more is heard of it, or at the end of a replay, no free
    /// can be taken back any more, so all are.
    pub fn errors_now(&self) -> u64 {
        match &self.mode {
            Mode::Live if self.live.exited().is_some() || self.stream_ended => u64::MAX,
            Mode::Live => self.present(),
            Mode::History { .. } if self.playhead() >= self.timeline.end => u64::MAX,
            Mode::History { .. } => self.playhead(),
            Mode::Frozen(m) => m.last_ts_ns(),
        }
    }

    /// Updates [`App::heap_rate`] about once per second. Drawing calls it:
    /// while the rate shown may change, the frame a second after the last
    /// measure measures it again, so that a program that stopped calling
    /// is seen to.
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
        if let Some((at, before)) = self.rate_sample
            && (self.heap_rate > 0.0 || calls != before)
        {
            self.chrome_by(at + Duration::from_secs(1));
        }
    }

    /// What `e` says as a message of the session, before it is applied: a
    /// collector's warning or failure, a change of the collection method,
    /// or the first loss of a kind.
    fn message_of(&self, e: &Event) -> Option<String> {
        let ledger = self.live.ledger();
        match &e.body {
            Body::Warning { from, text } => Some(format!("warning: {}: {text}", from.describe())),
            Body::Fault { from, text, .. } => Some(format!("{} failed: {text}", from.describe())),
            Body::Collection { method } if ledger.method().is_some_and(|(_, m)| m != &**method) => {
                Some(format!("data now comes from: {method}"))
            }
            Body::Lost { loss, count } if loss.noted() && ledger.count(*loss) == 0 => {
                Some(format!("lost: {}", loss.told(*count)))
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
            saved: self.saves_at_end(),
            heap: self.exit_heap.clone().or_else(|| self.heap_at_end(&self.timeline)),
        }
    }

    pub fn set_status(&mut self, text: impl Into<String>) {
        self.status = Some((text.into(), Instant::now()));
        self.told_of = None;
        self.held = self.hold_messages;
        self.changes += 1;
    }

    /// Tells the keys of the view that is open. The message goes with that view, since the
    /// same keys do something else then, or nothing.
    pub(crate) fn say_keys(&mut self, text: impl Into<String>) {
        self.set_status(text);
        self.told_of = Some(self.opened());
    }

    fn opened(&self) -> Opened {
        (self.tab, [self.time_view.is_some(), self.ram_view.is_some()], self.sites.open.clone())
    }

    /// The message on the status line, until it expires; then how far a search
    /// for contents is, while one is under way. Asked while drawing, it has the
    /// next frame drawn when the message expires.
    pub fn status(&self) -> Option<&str> {
        let is_open = self.told_of.as_ref().is_none_or(|told_of| *told_of == self.opened());
        let stays = |(text, at): &&(String, Instant)| is_open && (self.held || at.elapsed() < time_to_read(text));
        let Some((text, at)) = self.status.as_ref().filter(stays) else {
            return self.search_progress();
        };
        if !self.held {
            self.chrome_by(*at + time_to_read(text));
        }
        Some(text.as_str())
    }

    /// A key was pressed: the message shown stays no longer than it would have
    /// by itself.
    pub(crate) fn release_message(&mut self) {
        self.held = false;
    }

    /// Clears the status line, as Esc does, so that it shows the hints.
    pub fn clear_status(&mut self) {
        self.status = None;
        self.changes += 1;
    }

    /// The collectors are gone: nothing more will arrive (see
    /// [`App::stream_ended`]), and the timeline ends here.
    pub fn end_stream(&mut self) {
        self.timeline.end = self.present();
        self.stream_ended = true;
        self.changes += 1;
    }

    /// Notes, as `area` is drawn, what a click there finds.
    pub(crate) fn note(&self, area: ratatui::layout::Rect, spot: Spot) {
        self.spots.borrow_mut().note(area, spot);
    }

    /// What the frame shows, in short: a frame is due when this differs from
    /// what it was when the last one was drawn. Following the present, the
    /// samples collectors send every second or two do not count: a frame
    /// within a second shows them (see [`App::live_generation`]).
    pub fn shown_key(&self) -> (u64, u64) {
        let data = if self.following() { self.prompt_events } else { self.view().generation() };
        (data, self.changes)
    }

    /// The present's count of events applied, which changes with anything
    /// the collectors send: a frame within a second shows what changed
    /// unseen (see [`App::shown_key`]), and what the present gives while the
    /// view is paused, such as the timeline's new data.
    pub fn live_generation(&self) -> u64 {
        self.live.generation()
    }

    /// The time, for what a frame shows that depends on how long ago another
    /// was: the present, or in a cast, whose frames are drawn one after the
    /// other, when the frame comes as it plays.
    pub(crate) fn now(&self) -> Instant {
        self.shown_at.unwrap_or_else(Instant::now)
    }

    /// Has the frame drawn last redrawn by `at`, when something in the tab
    /// drawn changes by then without an event or a key: drawing calls this
    /// for each such thing, and the loop sleeps until the earliest. What
    /// lies around the tab says so with [`App::chrome_by`].
    pub fn redraw_by(&self, at: Instant) {
        self.redraw_at.set(Some(self.redraw_at.get().map_or(at, |t| t.min(at))));
    }

    /// [`App::redraw_by`] for a moment on the events' clock, which only
    /// moves on its own in a live session.
    pub(crate) fn redraw_by_ns(&self, t: u64) {
        if let Some(at) = self.instant_of(t) {
            self.redraw_by(at);
        }
    }

    /// [`App::redraw_by`] for what lies around the map tab's body: the
    /// header, the tabs, the inspector, the timeline and the status line. A
    /// frame due for that alone keeps the body as it was (see
    /// [`BodyPlan`]).
    pub fn chrome_by(&self, at: Instant) {
        self.chrome_at.set(Some(self.chrome_at.get().map_or(at, |t| t.min(at))));
    }

    /// [`App::chrome_by`] for a moment on the events' clock.
    pub(crate) fn chrome_by_ns(&self, t: u64) {
        if let Some(at) = self.instant_of(t) {
            self.chrome_by(at);
        }
    }

    /// When the events' clock reaches `t`, in a live session.
    fn instant_of(&self, t: u64) -> Option<Instant> {
        let clock = self.clock.as_ref()?;
        Some(Instant::now() + Duration::from_nanos(t.saturating_sub(clock())))
    }

    /// When what lies around the map tab's body goes stale (see
    /// [`App::chrome_by`]).
    pub fn chrome_at(&self) -> Option<Instant> {
        self.chrome_at.get()
    }

    /// When the frame drawn last goes stale (see [`App::redraw_by`]).
    pub fn redraw_at(&self) -> Option<Instant> {
        self.redraw_at.get()
    }

    /// A frame draws the map tab's body, or another tab: what the body
    /// drawn before found to go stale goes with it.
    pub(crate) fn forget_redraw(&self) {
        self.redraw_at.set(None);
    }

    /// The same for what lies around the map tab's body (see
    /// [`App::chrome_by`]).
    pub(crate) fn forget_chrome(&self) {
        self.chrome_at.set(None);
    }

    /// Whether memlive looks for something that will show in the Events tab:
    /// pointers, or the history of a block.
    pub(crate) fn is_looking(&self) -> bool {
        matches!(&self.findings, Some(f) if matches!(f.state, FindingsState::Working(_)))
            || matches!(&self.biography, Some(b) if matches!(b.state, BiographyState::Reading { .. }))
    }

    /// When the loop must come back for this session's tick, though nothing
    /// may wake it: while playing, while work done beside the interface is
    /// under way, while something waits to be sent, and when the next wrong
    /// free settles (see [`heapview::ERROR_SETTLE_NS`]).
    pub fn tick_at(&self, now: Instant) -> Option<Instant> {
        let playing = matches!(self.mode, Mode::History { playing: true, .. });
        let reading = self.is_looking()
            || self.samples.is_some()
            || self.judging.is_some()
            || self.is_searching()
            || self.ripple_moves()
            || self.is_back_at_bytes()
            || self.saving();
        if playing || reading || !self.outbox.is_empty() {
            return Some(now + BUSY_POLL);
        }
        let clock = self.clock.as_ref()?;
        let present = clock();
        let settles = self.live.heap().errors().iter().map(|e| e.ts_ns.saturating_add(heapview::ERROR_SETTLE_NS));
        let next = settles.filter(|&t| t > present).min()?;
        Some(now + Duration::from_nanos(next - present))
    }

    /// Says on the status line the wrong frees that settled since the last
    /// one said.
    fn announce_errors(&mut self) {
        let now = if self.live.exited().is_some() || self.stream_ended { u64::MAX } else { self.present() };
        let heap = self.live.heap();
        let fresh: Vec<&mlv_core::heap::HeapError> =
            heapview::settled_errors(heap, now).filter(|e| e.ts_ns > self.error_announced_ns).collect();
        let Some(last) = fresh.last() else { return };
        let more = if fresh.len() > 1 { format!(" (and {} more)", fresh.len() - 1) } else { String::new() };
        let text = format!("{}, thread {}{more} · E: show it", heapview::error_summary(last), last.tid);
        self.error_announced_ns = last.ts_ns;
        self.set_status(text);
    }

    /// Tells the collectors what to collect for the color mode, while this
    /// session is `shown`. Write heat costs the program page faults, access
    /// heat and the copy-on-write scan cost memlive time in the kernel:
    /// each is collected only while shown, and not at all for a process
    /// whose session is not the one shown.
    pub fn sync_focus(&self, shown: bool) {
        // Each collector starts once its mode has been shown for a while
        // (see [`HEAT_SETTLE`]); drawing calls this for every frame, which
        // starts it then.
        let now = Instant::now();
        let since = match self.mode_seen.get() {
            Some((mode, since)) if mode == self.color_mode => since,
            _ => {
                self.mode_seen.set(Some((self.color_mode, now)));
                now
            }
        };
        let settled = shown && now.duration_since(since) >= HEAT_SETTLE;
        if shown && !settled && self.color_mode.collected() {
            self.chrome_by(since + HEAT_SETTLE);
        }
        if let Some(focus) = &self.focus {
            focus.set_heat(settled && self.color_mode == ColorMode::Writes);
            focus.set_access_heat(settled && self.color_mode == ColorMode::Accesses);
            focus.set_sharing(settled && self.color_mode == ColorMode::Sharing);
        }
        self.sync_ram_view(shown);
    }

    /// Shows the map the way `other` does: the same tab, color mode and
    /// display toggles, while where it looks (cursor, granularity) stays
    /// this session's own. A heap color mode needs allocations traced here
    /// too, and the diff mode a baseline of its own; otherwise the color
    /// mode stays as it was.
    pub fn adopt_look(&mut self, other: &App) {
        // Where this session took clicks, and what the mouse did there, when it
        // was shown last.
        self.spots.get_mut().clear();
        self.pointer = mouse::Pointer::default();
        self.tab = other.tab;
        self.help = other.help.clone();
        let mode = other.color_mode;
        if mode != ColorMode::Diff && (!mode.is_heap() || self.live.heap().since_ns.is_some()) {
            self.color_mode = mode;
        }
        let g = &other.grid;
        (self.grid.hilbert, self.grid.borders, self.grid.shading, self.grid.bars) =
            (g.hilbert, g.borders, g.shading, g.bars);
        self.grid.true_scale = g.true_scale;
        self.adopt_size(g);
        if self.grid.packed != g.packed {
            self.toggle_packed();
        }
        // It was not drawn for a while.
        self.fit_anew();
        self.minimap = other.minimap;
        self.inspector.open = other.inspector.open;
        // The processes share one clock: the full-screen timeline stays open on
        // the same window of time.
        self.hold_timeline = other.hold_timeline;
        self.time_view = other.time_view.clone();
        let ram = other.ram_view.is_some() && self.computer.is_some();
        self.ram_view = ram.then(|| RamView::new(None));
    }

    /// Starts this session's view as `other`'s: its look, and where it
    /// looks, cursor and granularity included. A forked child starts with
    /// its parent's address space, so it opens on the same memory.
    pub fn adopt_view(&mut self, other: &App) {
        self.adopt_look(other);
        self.grid = other.grid.clone();
        self.keyed = std::cell::RefCell::new(other.keyed.borrow().clone());
    }
}

/// Whether an event is one of the samples collectors send every second or
/// two whatever happens, which the next frame may show: what tracing costs,
/// a sample of each mapping's memory (smaps), a comparison with /proc. Every
/// other event is drawn at once.
fn drawn_soon(body: &Body) -> bool {
    matches!(body, Body::TracerCost { .. } | Body::Usage(_) | Body::Synced { .. })
}
