//! How each cell of the map looks, and a record of what was drawn, so that
//! the legend can explain exactly the colors and glyphs on screen.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use mlv_core::arena::{ArenaId, Arenas};
use mlv_core::cells::CellSummary;
use mlv_core::chunks::fills;
use mlv_core::heap::{Allocation, StackId};
use mlv_core::pages::{PAGE_SIZE, PageCounts};
use mlv_core::{Model, Vma, VmaKind};
use ratatui::style::Color;

use crate::app::App;
use crate::heapview::{CountBy, Holder, Holders, Solo, call_site_key, untraced};
use crate::palette::{
    ColorMode, Family, HeatAge, Hue, InRam, PageState, Shades, Sharing, SizeClass, core_perms_key, kind_from_key,
    object_key, to_color,
};
use crate::ripple::Ripple;
use crate::squares::Face;

mod ripples;

/// How much of a cell its bar fills: the cell's mapped share, or in the
/// allocator's memory its share in live blocks ([`FillOf`]).
///
/// The bar's height shows it, in the cell's own color. The shading glyphs
/// `░▒▓` that earlier versions used mix the color with the background
/// into what looks like a darker shade of it, and a darker shade already
/// means "less in RAM"; a lower bar cannot be mistaken for that. The 7/8
/// bar `▇` is left out: it is the full cell with a contour along its top.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FillLevel {
    Empty,
    /// Less than half.
    Less,
    /// At least half.
    Half,
    /// At least three quarters.
    ThreeQuarters,
    Full,
}

impl FillLevel {
    /// The levels a bar is drawn at, fullest first.
    pub const BARS: [FillLevel; 4] = [FillLevel::Full, FillLevel::ThreeQuarters, FillLevel::Half, FillLevel::Less];

    pub fn of(share: f64) -> FillLevel {
        if share >= 1.0 {
            FillLevel::Full
        } else if share >= 0.75 {
            FillLevel::ThreeQuarters
        } else if share >= 0.5 {
            FillLevel::Half
        } else if share > 0.0 {
            FillLevel::Less
        } else {
            FillLevel::Empty
        }
    }

    pub fn glyph(self) -> &'static str {
        match self {
            FillLevel::Full => "█",
            FillLevel::ThreeQuarters => "▆",
            FillLevel::Half => "▄",
            FillLevel::Less => "▂",
            FillLevel::Empty => "·",
        }
    }

    /// The level next to its bar in the legend.
    pub fn label(self) -> &'static str {
        match self {
            FillLevel::Full => "all",
            FillLevel::ThreeQuarters => "¾",
            FillLevel::Half => "½",
            FillLevel::Less => "less",
            FillLevel::Empty => "none",
        }
    }

    /// The level in a sentence, for the inspector.
    pub fn phrase(self) -> &'static str {
        match self {
            FillLevel::Full => "all",
            FillLevel::ThreeQuarters => "¾ or more",
            FillLevel::Half => "half or more",
            FillLevel::Less => "under half",
            FillLevel::Empty => "none",
        }
    }
}

/// What a cell's bar measures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FillOf {
    /// The share of the cell covered by mappings.
    Mapped,
    /// In the allocator's memory while allocations are traced: the share of
    /// the cell in live blocks, with what glibc's malloc takes for them (see
    /// `mlv_core::chunks`).
    LiveBlocks,
    /// In solo mode: the share of the cell in the blocks the solo keeps.
    Solo,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Fill {
    /// From 0 to 1. A large square shows it finer than in [`FillLevel`]s.
    pub share: f64,
    pub of: FillOf,
}

impl Fill {
    pub fn level(self) -> FillLevel {
        FillLevel::of(self.share)
    }
}

/// The color of one cell.
#[derive(Clone, Debug, PartialEq)]
pub struct Look {
    pub hue: Hue,
    /// The hue's own color.
    pub base: (u8, u8, u8),
    /// The color to draw: the shade of `base` for the cell's residency.
    pub rgb: (u8, u8, u8),
    /// `rgb` as the terminal is sent it: 24-bit, or an entry of the
    /// 256-color palette chosen to keep the three shades apart.
    pub color: Color,
    /// The cell's residency, when shades show it.
    pub in_ram: Option<InRam>,
    /// The cell's bar, when bars are drawn (`f`, and not in dense mode).
    pub fill: Option<Fill>,
    /// Allocator memory that may be in use, for all that memlive knows: drawn hatched.
    pub unknown: bool,
    /// Nothing of its contents is in the core file shown: drawn `??`.
    pub lacking: bool,
}

impl Look {
    /// Whether the cell is drawn as not known (`??`) instead of with its
    /// usual glyph: not scanned yet, or not in the core file.
    pub fn unscanned(&self) -> bool {
        self.lacking || self.in_ram == Some(InRam::Unscanned) || self.hue == Hue::Page(PageState::Unknown)
    }

    /// What the map draws in the cell's square, before outlines and marks:
    /// hatching, `??` in the color itself, or the cell's bar in its shade.
    pub fn face(&self, truecolor: bool) -> Face {
        if self.unknown {
            Face::Hatched(self.color)
        } else if self.unscanned() {
            Face::Unknown(to_color(self.base, truecolor))
        } else {
            Face::Bar { color: self.color, share: self.fill.map_or(1.0, |f| f.share) }
        }
    }
}

/// The most bytes the hex view reads from its cursor on for the
/// inspector: room for the start of a string.
pub const CURSOR_BYTES: u64 = 64;

/// What a frame drew, for the legend.
#[derive(Debug, Default)]
pub struct Seen {
    /// Every hue drawn, with the number of cells of it.
    pub hues: HashMap<Hue, u64>,
    /// Residency steps drawn.
    pub steps: HashSet<InRam>,
    /// How the cursor's cell looks under the cursor's brackets.
    pub cursor: Option<Look>,
    /// The hex view drew this frame instead of the grid: its colors are
    /// those of the blocks behind bytes and of what pointers point to.
    pub hex: bool,
    /// The hex view dimmed glibc's chunk headers.
    pub chunk_headers: bool,
    /// The bytes from the hex cursor on, as many as could be read up to
    /// [`CURSOR_BYTES`], for the inspector to decode.
    pub hex_bytes: Vec<u8>,
    /// The value of the 8-byte word that holds the hex cursor, which `f`
    /// follows, where it could be read.
    pub hex_word: Option<u64>,
    /// Bars drawn that show the share of a cell in live blocks (in the
    /// allocator's memory) rather than its mapped share.
    pub heap_glyphs: bool,
    /// `╱╱`: allocator memory that may be in use.
    pub hatched: bool,
    /// `??`: not scanned yet.
    pub unscanned: bool,
    /// Bars drawn in solo mode, which show the share of a cell in the
    /// chosen site's or thread's blocks.
    pub solo_glyphs: bool,
    /// Cells that ripples reached, which are full squares also where bars are shown.
    pub lit: bool,
    /// [`crate::ui::START`]: where the ripples started.
    pub started: bool,
    /// `▸◂`: a thread's stack pointer.
    pub stack_pointers: bool,
    /// `<>`: the watched cell.
    pub watched: bool,
    /// [`crate::ui::HIT`]: a cell, or in the hex view bytes, that held what `/`
    /// looked for.
    pub hits: bool,
}

/// Decides the color of cells for one frame.
pub struct Painter<'a> {
    app: &'a App,
    view: &'a Model,
    /// Whether shades show residency: the user wants it (`o`) and pages
    /// have been scanned at all. Without any scan (residency is not
    /// available, or the first scan has not arrived) every cell would be
    /// "not scanned"; it is better then to show the colors as they are and
    /// say so in the legend.
    shading: bool,
    /// Whether cells get bars: the user wants them (`f`) and the grid has
    /// room for glyphs (not in dense mode).
    bars: bool,
    /// Whether glibc's malloc allocated the blocks, so that what it takes for
    /// them is known.
    chunks: bool,
    /// What `O` lights up, while the map shows it.
    ripple: Option<&'a Ripple>,
    bytes_per_cell: u64,
    shades: Shades,
    /// Names of the objects seen by [`Painter::class_of`], by class key.
    objects: RefCell<HashMap<u64, Arc<str>>>,
    /// Whether memlive knows any blocks of the program. Of one that it does not
    /// trace, it knows none, and the allocator's memory is drawn as any other.
    knows_blocks: bool,
    /// Whether each mapping drawn is allocator memory, by its start
    /// ([`Painter::is_allocator`]).
    allocator: RefCell<HashMap<u64, bool>>,
    /// The cells' blocks counted by site or thread, with the names of the
    /// sites seen so far in the frame.
    holders: Holders<'a>,
    /// The function of the call site of a stack that changed the address
    /// space, if it has one, computed once per frame.
    call_sites: HashMap<StackId, Option<Arc<str>>>,
    /// Each pool's name as the legend shows it.
    pool_names: HashMap<Arc<str>, Arc<str>>,
    /// The arena of each mapping whose cells were drawn, by its start.
    arenas: HashMap<u64, ArenaId>,
    /// What tells them.
    finder: Arenas<'a>,
    /// The moment shown, against which write heat is measured.
    now: u64,
    /// The moment shown follows the present, which moves with time: the
    /// heat and age steps then change without an event.
    moving: bool,
    /// The earliest moment after `now` at which a cell drawn moves on to an
    /// older step of heat or age, while `moving`.
    next_step: std::cell::Cell<Option<u64>>,
    pub seen: Seen,
}

impl<'a> Painter<'a> {
    /// A painter for the grid's cells.
    pub fn new(app: &'a App) -> Painter<'a> {
        Painter::with_cells_of(app, app.grid.bytes_per_cell)
    }

    /// A painter for cells of `bytes_per_cell` bytes, which the grid need
    /// not be drawing: the hex view colors each byte as a cell of one byte.
    pub fn with_cells_of(app: &'a App, bytes_per_cell: u64) -> Painter<'a> {
        let view = app.view();
        let by = if app.color_mode == ColorMode::Thread { CountBy::Thread } else { CountBy::Site };
        Painter {
            app,
            view,
            shading: residency_shown(app),
            bars: app.grid.bars && !app.grid.size.is_dense(),
            chunks: view.heap().in_glibc_chunks(),
            ripple: app.ripple_shown(),
            bytes_per_cell,
            shades: Shades::new(app.truecolor),
            objects: RefCell::new(HashMap::new()),
            knows_blocks: app.knows_blocks(),
            allocator: RefCell::new(HashMap::new()),
            holders: Holders::new(view.heap(), by, app.solo.as_ref()),
            call_sites: HashMap::new(),
            pool_names: HashMap::new(),
            arenas: HashMap::new(),
            finder: view.arenas(),
            now: app.playhead(),
            moving: app.following() && app.time_moves(),
            next_step: std::cell::Cell::new(None),
            seen: Seen::default(),
        }
    }

    /// The earliest moment a cell drawn so far changes its step of heat or
    /// age, if one will as time passes (see [`HeatAge::next_step`]).
    pub fn next_step(&self) -> Option<u64> {
        self.next_step.get()
    }

    /// Notes when a cell of time `t`, whose newest step lasts `recent`,
    /// moves on to an older step of heat or age.
    fn note_step(&self, t: Option<u64>, recent: u64) {
        if let Some(t) = t.filter(|_| self.moving)
            && let Some(at) = HeatAge::next_step(t, self.now, recent)
        {
            self.next_step.set(Some(self.next_step.get().map_or(at, |n| n.min(at))));
        }
    }

    /// The class key of a mapping, for `mlv_core::cells::summarize_row`.
    pub fn class_of(&self, vma: &Vma) -> u64 {
        if self.app.color_mode == ColorMode::Perms
            && let Some(m) = self.app.core.as_ref().and_then(|c| c.mapping(vma.start))
        {
            return core_perms_key(vma.perms, m.access_known());
        }
        if self.app.color_mode == ColorMode::Kind {
            return self.finder.kind_of(vma) as u64;
        }
        let key = self.app.color_mode.class_of(vma);
        if self.app.color_mode == ColorMode::Object
            && let Some(name) = &vma.name
        {
            self.objects.borrow_mut().entry(key).or_insert_with(|| name.clone());
        }
        key
    }

    /// Whether `vma` is allocator memory whose blocks memlive knows, for
    /// `mlv_core::cells::summarize_row`: asked once per mapping in a frame, since
    /// finding out can mean looking for a live block in all of a large mapping.
    pub fn is_allocator(&self, vma: &Vma) -> bool {
        self.knows_blocks
            && *self.allocator.borrow_mut().entry(vma.start).or_insert_with(|| self.finder.of(vma).is_some())
    }

    /// The look of the cell at `addr`, or `None` if nothing is mapped there.
    /// Records the hue and the residency step for the legend, and the look
    /// of the cursor's cell for the inspector.
    pub fn look(&mut self, addr: u64, cell: &CellSummary) -> Option<Look> {
        let class = cell.dominant?;
        let lit = self.ripple.and_then(|ripple| ripple.lit(addr, addr.saturating_add(self.bytes_per_cell)));
        let (hue, kept) = match (self.ripple, lit) {
            (None, _) => self.hue_of(addr, cell, class),
            (Some(ripple), Some(_)) => (self.lit_hue(ripple, addr, cell, class), None),
            (Some(_), None) => (ripples::unlit_hue(cell), None),
        };
        let base = hue.rgb();
        let in_ram = (self.shading && hue.shows_residency()).then(|| InRam::of(&cell.pages, cell.mapped_pages()));
        if let Some(step) = in_ram {
            self.seen.steps.insert(step);
        }
        let (rgb, color) = match (self.ripple, lit) {
            (Some(ripple), Some(step)) => {
                self.seen.lit = true;
                let rgb = ripple.light(base, step);
                (rgb, to_color(rgb, self.app.truecolor))
            }
            _ => {
                let (shades, step) = (self.shades.of(base), in_ram.unwrap_or(InRam::All));
                (shades.rgb(step), shades.color(step))
            }
        };
        // A cell that was reached lights up as a whole: one block is a thin line in it
        // otherwise. Nothing else is said of it, neither how full it is nor what is not
        // known of it.
        let whole = lit.is_some();
        let fill = (self.bars && !whole).then(|| self.fill(cell, &hue, kept));
        let lacking = self.app.core.as_ref().is_some_and(|c| c.lacks(addr, addr.saturating_add(self.bytes_per_cell)));
        let (unknown, lacking) = (cell.unknown && !whole, lacking && !whole);
        let look = Look { base, rgb, color, in_ram, fill, unknown, lacking, hue };
        *self.seen.hues.entry(look.hue.clone()).or_default() += 1;
        if self.app.grid.cursor == Some(addr) && self.app.hex.is_none() {
            self.seen.cursor = Some(look.clone());
        }
        Some(look)
    }

    /// The hue that the color mode gives the cell at `addr`, whose mappings are
    /// mostly of `class`. In solo mode, also the bytes of the chosen blocks in it.
    fn hue_of(&mut self, addr: u64, cell: &CellSummary, class: u64) -> (Hue, Option<u64>) {
        let hue = match self.app.color_mode {
            ColorMode::Kind => Hue::Kind(self.kind_shown(kind_from_key(class), cell)),
            ColorMode::Perms => Hue::Perms(class),
            ColorMode::Object => match self.objects.borrow().get(&class).cloned() {
                Some(name) => Hue::Object { slot: self.slot(Family::Object, class), name },
                None => Hue::Anonymous,
            },
            ColorMode::Pages => Hue::Page(self.page_state(addr, cell)),
            ColorMode::Writes => {
                self.note_step(cell.written, HeatAge::HEAT_RECENT_NS);
                Hue::Written(HeatAge::of(cell.written, self.now))
            }
            // A cell seen used lately says so even if it is not watched any
            // more; one never seen used is cold only if it was watched.
            ColorMode::Accesses => {
                self.note_step(cell.accessed, HeatAge::HEAT_RECENT_NS);
                match HeatAge::of(cell.accessed, self.now) {
                    HeatAge::Older if !cell.access_tracked => Hue::NotTracked,
                    age => Hue::Accessed(age),
                }
            }
            ColorMode::Sharing => Sharing::dominant(&cell.sharing).map_or(Hue::NotTracked, Hue::Shared),
            ColorMode::Site
            | ColorMode::Thread
            | ColorMode::Arena
            | ColorMode::Age
            | ColorMode::Size
            | ColorMode::Diff => return self.heap_hue(addr, cell),
        };
        (hue, None)
    }

    /// The bar of a cell: its share in live blocks inside the allocator's
    /// memory while allocations are traced, where that tells more than "all
    /// of it is mapped", and its mapped share elsewhere. Bloat has no live
    /// block by definition, and memory that shrank since the baseline often
    /// has none left: their bar shows the mapped share, so that they are
    /// solid patches of color rather than dots. In solo mode, a cell kept
    /// for the chosen blocks shows their share (`kept`, in bytes): a cell
    /// they barely touch is kept too, with a low bar.
    fn fill(&self, cell: &CellSummary, hue: &Hue, kept: Option<u64>) -> Fill {
        let live = cell.heap.allocated;
        let taken = if !self.chunks || live == 0 {
            live
        } else if self.is_taken(cell) {
            self.bytes_per_cell
        } else {
            cell.heap.taken
        };
        let heap = cell.heap_like && !cell.unknown && !matches!(hue, Hue::Bloat | Hue::Shrank);
        let (of, bytes) = match kept {
            // Their part of what malloc takes for all blocks of the cell.
            Some(bytes) if live > 0 => {
                let part = u128::from(bytes) * u128::from(taken) / u128::from(live);
                (FillOf::Solo, part as u64)
            }
            Some(bytes) => (FillOf::Solo, bytes),
            None if heap => (FillOf::LiveBlocks, taken),
            None => (FillOf::Mapped, cell.mapped),
        };
        Fill { share: bytes as f64 / self.bytes_per_cell as f64, of }
    }

    /// Whether glibc's malloc took all of the cell for live blocks. It can
    /// have, though the cell holds no byte of one: at 16 bytes a cell, what
    /// malloc rounds a block up to fills a cell.
    fn is_taken(&self, cell: &CellSummary) -> bool {
        self.chunks && fills(cell.heap.taken, self.bytes_per_cell)
    }

    /// In the heap modes: what the blocks of the cell are, or why it has
    /// none to color. In solo mode, also the bytes of the chosen blocks in
    /// the cell, which its bar shows.
    fn heap_hue(&mut self, addr: u64, cell: &CellSummary) -> (Hue, Option<u64>) {
        let app = self.app;
        let h = &cell.heap;
        let end = addr.saturating_add(self.bytes_per_cell);
        // A pool the program names (include/memlive.h) is what its blocks
        // are: it wins over the block from malloc or the mapping that
        // holds it, and gets a color of its own.
        if app.color_mode == ColorMode::Site
            && !matches!(app.solo, Some(Solo::Kept(_)))
            && let Some((name, bytes)) = self.pool_in(addr)
        {
            let kept = match &app.solo {
                Some(Solo::Site(solo)) if *name != **solo => return (Hue::SoloOther, None),
                Some(Solo::Site(_)) => Some(bytes),
                _ => None,
            };
            return (Hue::Site { slot: self.slot(Family::Site, object_key(&name)), name }, kept);
        }
        if app.color_mode == ColorMode::Diff {
            let Some(baseline) = app.diff.as_ref() else { return (Hue::NoBlock, None) };
            let then = baseline.heap.summary(addr, end).allocated;
            let hue = match h.allocated.cmp(&then) {
                _ if h.allocated == 0 && then == 0 && cell.unknown => Hue::UnknownHeap,
                _ if h.allocated == 0 && then == 0 => Hue::NoBlock,
                std::cmp::Ordering::Greater => Hue::Grew,
                std::cmp::Ordering::Less => Hue::Shrank,
                std::cmp::Ordering::Equal => Hue::Same,
            };
            return (hue, None);
        }
        if h.allocated == 0 {
            return (self.blockless_hue(addr, cell), None);
        }
        // The blocks the cell is drawn from: all of them, or in solo mode
        // the chosen ones. A cell that holds none of those is dimmed, and
        // one that holds any is kept, whoever holds most of it.
        let counted = (matches!(app.color_mode, ColorMode::Site | ColorMode::Thread) || app.solo.is_some())
            .then(|| self.holders.count(addr, end));
        let kept = match (&app.solo, counted) {
            (Some(_), Some(held)) if held.bytes == 0 => return (Hue::SoloOther, None),
            (Some(_), Some(held)) => Some(held.bytes),
            _ => None,
        };
        let hue = match app.color_mode {
            ColorMode::Age | ColorMode::Size => {
                let largest = match app.solo {
                    Some(_) => self.holders.largest(addr, end),
                    None => self.view.heap().largest_block(addr, end),
                };
                largest.map_or(Hue::NoBlock, |(_, al)| self.block_hue(&al))
            }
            ColorMode::Arena => self.arena_hue(cell),
            _ => counted.and_then(|held| held.top).map_or(Hue::NoBlock, |top| self.holder_hue(top)),
        };
        (hue, kept)
    }

    /// The hue of `al`, the block that a cell is drawn by, by its age or its size.
    fn block_hue(&self, al: &Allocation) -> Hue {
        match self.app.color_mode {
            // Found by a heap walk: no time of birth to color by (its size is
            // known).
            ColorMode::Age if untraced(al.stack) => Hue::Untraced,
            ColorMode::Age => {
                self.note_step(Some(al.born_ns), HeatAge::AGE_RECENT_NS);
                Hue::Born(HeatAge::since(al.born_ns, self.now))
            }
            _ => Hue::Sized(SizeClass::of(al.size)),
        }
    }

    fn arena_hue(&mut self, cell: &CellSummary) -> Hue {
        // The brk heap has a color of its own and takes no slot.
        let slot = match self.arena(cell.owner) {
            ArenaId::Main => 0,
            ArenaId::At(base) => self.slot(Family::Arena, base),
            ArenaId::OnTheirOwn => self.slot(Family::Arena, 1),
        };
        Hue::Arena { id: self.arena(cell.owner), slot }
    }

    /// The hue of a cell most of whose bytes are `holder`'s.
    fn holder_hue(&self, (holder, _): (Holder, u64)) -> Hue {
        match holder {
            Holder::Thread(tid) => Hue::Thread { tid, slot: self.slot(Family::Thread, tid as u64) },
            Holder::Site(i) if !self.holders.is_untraced(i) => {
                let name = self.holders.name(i).clone();
                Hue::Site { slot: self.slot(Family::Site, object_key(&name)), name }
            }
            // Found by a heap walk: no site, no thread.
            _ => Hue::Untraced,
        }
    }

    /// A cell of the heap modes without a live block: what it is instead.
    fn blockless_hue(&mut self, addr: u64, cell: &CellSummary) -> Hue {
        let h = &cell.heap;
        if cell.unknown {
            return Hue::UnknownHeap;
        }
        // Free in the allocator, yet in RAM.
        if cell.heap_like && h.known_free > 0 && cell.pages.resident() > 0 && !self.is_taken(cell) {
            return Hue::Bloat;
        }
        // Outside the allocator, memory a traced call mapped is the code's
        // that mapped it, as a block is the code's that allocated it.
        if self.app.color_mode == ColorMode::Site
            && !cell.heap_like
            && let Some(name) = self.mapped_by(addr)
        {
            match &self.app.solo {
                Some(Solo::Site(solo)) if *name != **solo => return Hue::SoloOther,
                Some(Solo::Kept(_)) => return Hue::SoloOther,
                _ => {}
            }
            return Hue::Site { slot: self.slot(Family::Site, object_key(&name)), name };
        }
        Hue::NoBlock
    }

    /// The pool holding most of the cell at `addr`, by its name as the
    /// legend shows it ("pool frames"), with its bytes in the cell, if the
    /// program names pools. Where a pool is cut from another's blocks, its own
    /// blocks count, not those around them.
    fn pool_in(&mut self, addr: u64) -> Option<(Arc<str>, u64)> {
        let heap = self.view.heap();
        if heap.pools().is_empty() {
            return None;
        }
        let end = addr.saturating_add(self.bytes_per_cell);
        let mut bytes: Vec<(&Arc<str>, u64)> = Vec::new();
        for (_, b, inside) in heap.pool_shares_in(addr, end) {
            match bytes.iter_mut().find(|(p, _)| **p == b.pool) {
                Some((_, n)) => *n += inside,
                None => bytes.push((&b.pool, inside)),
            }
        }
        let (pool, inside) = bytes.into_iter().max_by_key(|(_, n)| *n)?;
        let name = self.pool_names.entry(pool.clone()).or_insert_with(|| format!("pool {pool}").into()).clone();
        Some((name, inside))
    }

    /// The color slot of a key: the first keys drawn get the colors
    /// farthest apart, and keep them for the session.
    fn slot(&self, family: Family, key: u64) -> u32 {
        self.app.keyed.borrow_mut().slot(family, key)
    }

    /// The kind that colors `cell`, whose mappings are mostly of `kind`. Without
    /// eBPF, an arena grows unseen until /proc is read again, usually a tenth of
    /// a second later, while the agent tells of a new block at once. A block in
    /// the reserved rest of an arena therefore says that the program uses it by
    /// now.
    fn kind_shown(&self, kind: VmaKind, cell: &CellSummary) -> VmaKind {
        let is_arena = |v: &Vma| matches!(self.finder.of(v), Some(ArenaId::At(_)));
        let grew = kind == VmaKind::Guard
            && cell.heap.allocated > 0
            && cell.owner.and_then(|at| self.view.vma_at(at)).is_some_and(is_arena);
        if grew { VmaKind::Malloc } else { kind }
    }

    /// The state of most pages of the cell at `addr`. Memory without access
    /// counts only in a cell that holds nothing else, as for its kind.
    fn page_state(&self, addr: u64, cell: &CellSummary) -> PageState {
        if cell.usable == 0 || cell.usable == cell.mapped {
            return PageState::dominant(&cell.pages, cell.mapped_pages());
        }
        let end = addr.saturating_add(self.bytes_per_cell);
        let mut pages = PageCounts::default();
        for v in self.view.overlapping(addr, end).filter(|v| !v.perms.is_none()) {
            pages.add(&self.view.residency().counts(v.start.max(addr), v.end.min(end)));
        }
        PageState::dominant(&pages, cell.usable.div_ceil(PAGE_SIZE))
    }

    /// The function that mapped the first memory of the cell at `addr`
    /// that a traced call made, if its call site is known. Only memory the
    /// program can use counts: not a reservation without access (glibc
    /// reserves 64 MiB for each arena, and makes it usable as the arena
    /// grows), nor memlive's own rings in a launched program.
    fn mapped_by(&mut self, addr: u64) -> Option<Arc<str>> {
        let view = self.view;
        let end = addr.saturating_add(self.bytes_per_cell);
        // Most cells hold nothing that a traced call made.
        view.origins_in(addr, end).next()?;
        let mut usable = view.overlapping(addr, end).filter(|v| !v.perms.is_none() && !v.is_the_agents());
        let o = usable.find_map(|v| view.origins_in(v.start.max(addr), v.end.min(end)).next())?;
        self.call_sites.entry(o.stack).or_insert_with(|| call_site_key(view, o.stack).map(Arc::from)).clone()
    }

    /// The arena of the mapping starting at `owner`. Blocks outside any
    /// arena count as mapped on their own.
    fn arena(&mut self, owner: Option<u64>) -> ArenaId {
        let Some(start) = owner else { return ArenaId::OnTheirOwn };
        let (view, finder) = (self.view, &self.finder);
        *self
            .arenas
            .entry(start)
            .or_insert_with(|| view.vma_at(start).and_then(|v| finder.of(v)).unwrap_or(ArenaId::OnTheirOwn))
    }
}

/// Whether shades show residency in the current view. Not while ripples spread,
/// whose steps the brightness tells.
pub fn residency_shown(app: &App) -> bool {
    app.grid.shading
        && app.color_mode != ColorMode::Pages
        && !app.view().residency().is_empty()
        && app.ripple_shown().is_none()
}

/// Whether bars show the fill of cells in the current view.
pub fn bars_shown(app: &App) -> bool {
    app.grid.bars && !app.grid.size.is_dense() && app.hex.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TargetSummary;
    use crate::squares::SquareSize;
    use mlv_core::cells::summarize_row;
    use mlv_core::layout::Geometry;
    use mlv_core::pages::{PageFlags, PageRun};
    use mlv_core::vma::classify;
    use mlv_core::{Body, Event, Perms, Source};

    fn app() -> App {
        let mut app = App::new(TargetSummary::default());
        app.truecolor = true;
        let perms = Perms::parse("rw-p").unwrap();
        let vma = Vma {
            start: 0x10000,
            end: 0x20000,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: Some("/usr/lib/libdemo.so".into()),
            kind: classify(perms, 0, Some("/usr/lib/libdemo.so")),
        };
        app.apply_live(Event::new(0, Source::ProcPoll, Body::map(vma)));
        app.grid.bytes_per_cell = 0x4000;
        app
    }

    fn cell(present: u64) -> CellSummary {
        CellSummary {
            mapped: 0x4000,
            dominant: Some(mlv_core::VmaKind::Data as u64),
            mappings: 1,
            owner: Some(0x10000),
            pages: PageCounts { known: 4, present, ..Default::default() },
            ..Default::default()
        }
    }

    fn scanned() -> App {
        let mut app = app();
        let runs = vec![PageRun { start: 0x10000, end: 0x11000, flags: PageFlags(PageFlags::PRESENT) }];
        app.apply_live(Event::new(1, Source::PageScan, Body::PageRuns { start: 0x10000, end: 0x20000, runs }));
        app
    }

    #[test]
    fn shade_follows_residency_in_three_steps() {
        let app = scanned();
        let mut p = Painter::new(&app);
        let all = p.look(0x10000, &cell(4)).unwrap();
        let some = p.look(0x10000, &cell(1)).unwrap();
        let none = p.look(0x10000, &cell(0)).unwrap();
        assert_eq!(all.rgb, all.base);
        assert_eq!((some.in_ram, none.in_ram), (Some(InRam::Some), Some(InRam::None)));
        assert_eq!((some.rgb, none.rgb), (InRam::Some.apply(all.base), InRam::None.apply(all.base)));
        let (r, g, b) = none.rgb;
        assert_eq!(none.color, Color::Rgb(r, g, b));
        assert_eq!(p.seen.hues.get(&Hue::Kind(mlv_core::VmaKind::Data)), Some(&3));
        assert_eq!(p.seen.steps.len(), 3);
    }

    #[test]
    fn without_any_scan_colors_are_not_shaded() {
        let app = app();
        let mut p = Painter::new(&app);
        let look = p.look(0x10000, &cell(0)).unwrap();
        assert_eq!((look.in_ram, look.rgb), (None, look.base));
    }

    #[test]
    fn bars_show_the_mapped_share_and_can_be_turned_off() {
        let mut app = scanned();
        let mut half = cell(2);
        half.mapped = 0x2000;
        let mut p = Painter::new(&app);
        let look = p.look(0x10000, &half).unwrap();
        assert_eq!(look.fill, Some(Fill { share: 0.5, of: FillOf::Mapped }));
        assert_eq!(look.face(true).glyph(), "▄");
        assert_eq!(look.in_ram, Some(InRam::All), "both mapped pages are in RAM: the bar is not a shade");
        app.grid.bars = false;
        let mut p = Painter::new(&app);
        let look = p.look(0x10000, &half).unwrap();
        assert_eq!((look.fill, look.face(true).glyph()), (None, "█"));
        app.grid.bars = true;
        app.grid.size = SquareSize::Dense;
        let mut p = Painter::new(&app);
        assert_eq!(p.look(0x10000, &half).unwrap().fill, None, "dense mode has no room for glyphs");
    }

    #[test]
    fn fill_levels_never_use_the_contour_glyph() {
        let shares = [0.0, 0.01, 0.49, 0.5, 0.74, 0.75, 0.99, 1.0];
        let levels: Vec<_> = shares.iter().map(|s| FillLevel::of(*s)).collect();
        use FillLevel::*;
        assert_eq!(levels, [Empty, Less, Less, Half, Half, ThreeQuarters, ThreeQuarters, Full]);
        assert!(levels.iter().all(|l| l.glyph() != "▇" && l.glyph() != "▊"));
    }

    #[test]
    fn the_cursor_cell_is_recorded() {
        let mut app = scanned();
        app.grid.cursor = Some(0x14000);
        let mut p = Painter::new(&app);
        p.look(0x10000, &cell(4));
        assert_eq!(p.seen.cursor, None);
        let look = p.look(0x14000, &cell(0)).unwrap();
        assert_eq!(p.seen.cursor, Some(look));
    }

    const ARENA: u64 = 0x7f00_0000_0000;

    /// An arena whose first page holds thirty 64-byte blocks of one site,
    /// half of them from each of two call stacks, then one 1 KiB block of
    /// another site, laid out as glibc cuts chunks (a 16-byte header before
    /// each block, 80-byte chunks for 64 bytes, 1040 for 1 KiB). The small
    /// blocks hold more bytes, 1920 against 1024; the other block is the
    /// largest, and each of the two stacks holds less than it (960 bytes).
    /// Small blocks by thread 1, the large one by thread 2.
    fn page_of_two_sites() -> (App, CellSummary) {
        let mut app = App::new(TargetSummary::default());
        app.truecolor = true;
        let perms = Perms::parse("rw-p").unwrap();
        let vma = Vma {
            start: ARENA,
            end: ARENA + 0x21000,
            perms,
            offset: 0,
            dev: (0, 0),
            inode: 0,
            name: None,
            kind: classify(perms, 0, None),
        };
        let by = |tid: u32, body: Body| Event { ts_ns: 2, tid, src: Source::Agent, body };
        let mut events = vec![
            Event::new(1, Source::ProcPoll, Body::map(vma)),
            by(1, Body::HeapTraced { from_start: true }),
            by(1, Body::StackNames { id: 1, names: vec!["malloc".into(), "Small::make()".into()] }),
            by(1, Body::StackNames { id: 3, names: vec!["Small::make()".into(), "main".into()] }),
            by(2, Body::StackNames { id: 2, names: vec!["Big::make()".into()] }),
            by(2, Body::StackNames { id: 4, names: vec!["Other::make()".into()] }),
        ];
        let mut chunk = ARENA;
        for k in 0..30 {
            events.push(by(1, Body::Alloc { addr: chunk + 16, size: 64, stack: 1 + 2 * (k % 2) }));
            chunk += 80;
        }
        events.push(by(2, Body::Alloc { addr: chunk + 16, size: 1024, stack: 2 }));
        chunk += 1040;
        assert!(chunk <= ARENA + 4096, "the chunks fit a page");
        // A block of the third site elsewhere, for its stack to be known.
        events.push(by(2, Body::Alloc { addr: ARENA + 0x8010, size: 64, stack: 4 }));
        for e in events {
            app.apply_live(e);
        }
        app.grid.bytes_per_cell = 4096;
        let heap = app.view().heap().summary(ARENA, ARENA + 4096);
        let cell = CellSummary {
            mapped: 4096,
            dominant: Some(mlv_core::VmaKind::Anon as u64),
            mappings: 1,
            owner: Some(ARENA),
            heap,
            heap_like: true,
            ..Default::default()
        };
        (app, cell)
    }

    fn site_of(hue: &Hue) -> &str {
        match hue {
            Hue::Site { name, .. } => name,
            other => panic!("not a site: {other:?}"),
        }
    }

    #[test]
    fn a_cell_is_drawn_as_the_site_with_the_most_bytes_in_it() {
        let (mut app, cell) = page_of_two_sites();
        assert_eq!(cell.heap.allocated, 1920 + 1024);
        app.color_mode = ColorMode::Site;
        let look = Painter::new(&app).look(ARENA, &cell).unwrap();
        assert_eq!(site_of(&look.hue), "Small::make()", "its two stacks count together");
        assert_eq!(look.fill, Some(Fill { share: 3440.0 / 4096.0, of: FillOf::LiveBlocks }), "what malloc takes");
        app.color_mode = ColorMode::Thread;
        let look = Painter::new(&app).look(ARENA, &cell).unwrap();
        assert!(matches!(look.hue, Hue::Thread { tid: 1, .. }), "{:?}", look.hue);
    }

    #[test]
    fn solo_keeps_every_cell_holding_the_chosen_blocks_with_a_bar_for_their_share() {
        let (mut app, cell) = page_of_two_sites();
        app.color_mode = ColorMode::Site;
        let solo = |app: &mut App, solo: Solo| {
            app.solo = Some(solo);
            Painter::new(app).look(ARENA, &cell).unwrap()
        };
        let look = solo(&mut app, Solo::Site("Small::make()".into()));
        assert_eq!(site_of(&look.hue), "Small::make()");
        assert_eq!(look.fill, Some(Fill { share: 2243.0 / 4096.0, of: FillOf::Solo }));
        let look = solo(&mut app, Solo::Site("Big::make()".into()));
        assert_eq!(site_of(&look.hue), "Big::make()", "kept, though another site holds more");
        assert_eq!(look.fill, Some(Fill { share: 1196.0 / 4096.0, of: FillOf::Solo }));
        let look = solo(&mut app, Solo::Site("Other::make()".into()));
        assert_eq!((look.hue, look.fill.map(|f| f.of)), (Hue::SoloOther, Some(FillOf::LiveBlocks)));
        // By thread: the cell holds a block of thread 2, colored by its
        // site, which is all the thread holds there.
        let look = solo(&mut app, Solo::Thread(2));
        assert_eq!(site_of(&look.hue), "Big::make()");
        app.color_mode = ColorMode::Size;
        let look = solo(&mut app, Solo::Site("Small::make()".into()));
        assert_eq!(look.hue, Hue::Sized(SizeClass::of(64)), "the size of the largest block kept");
    }

    /// A heap in RAM with blocks of `size` bytes, one every `apart` bytes, and
    /// how the painter draws the cell of `bytes` bytes at `at`.
    fn drawn_among_blocks(size: u64, apart: u64, at: u64, bytes: u64) -> Look {
        let mut app = App::new(TargetSummary::default());
        app.color_mode = ColorMode::Site;
        app.grid.bytes_per_cell = bytes;
        let perms = Perms::parse("rw-p").unwrap();
        let name: Arc<str> = "[heap]".into();
        let kind = classify(perms, 0, Some(&name));
        let (start, end) = (ARENA, ARENA + 0x21000);
        let vma = Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, name: Some(name), kind };
        let agent = |ts_ns, body| Event { ts_ns, tid: 1, src: Source::Agent, body };
        app.apply_live(Event::new(1, Source::ProcPoll, Body::map(vma)));
        app.apply_live(agent(1, Body::HeapTraced { from_start: true }));
        for block in (ARENA + 16..ARENA + 0x8000).step_by(apart as usize) {
            // Each takes the place of a larger block that was freed.
            let longer = apart - 8;
            app.apply_live(agent(2, Body::Alloc { addr: block, size: longer, stack: 1 }));
            app.apply_live(agent(3, Body::Free { addr: block, size: None, stack: 1 }));
            app.apply_live(agent(4, Body::Alloc { addr: block, size, stack: 1 }));
        }
        let cell = CellSummary {
            mapped: bytes,
            dominant: Some(mlv_core::VmaKind::Heap as u64),
            mappings: 1,
            owner: Some(ARENA),
            heap: app.view().heap().summary(at, at + bytes),
            heap_like: true,
            pages: PageCounts { known: 1, present: 1, ..Default::default() },
            ..Default::default()
        };
        Painter::new(&app).look(at, &cell).unwrap()
    }

    /// malloc puts a header before each block and rounds its size up. Nothing
    /// of a page full of small blocks is free: its bar is full, not lower by
    /// the share of those bytes.
    #[test]
    fn what_malloc_adds_to_a_block_is_not_drawn_as_free() {
        let full = Some(Fill { share: 1.0, of: FillOf::LiveBlocks });
        for bytes in [64, 1024, 4096, 16384] {
            assert_eq!(
                drawn_among_blocks(24, 32, ARENA + 0x1000, bytes).fill,
                full,
                "blocks of 24 bytes, {bytes} a cell"
            );
        }
        // With 32 bytes free between two blocks, the page is not full.
        let half = Some(Fill { share: 0.5, of: FillOf::LiveBlocks });
        assert_eq!(drawn_among_blocks(24, 64, ARENA + 0x1000, 4096).fill, half);
        // Another allocator, which keeps its blocks side by side.
        assert_eq!(drawn_among_blocks(64, 64, ARENA + 0x1000, 4096).fill, full);
        assert_eq!(drawn_among_blocks(40, 40, ARENA + 0x1000, 4096).fill, full);
    }

    /// The last bytes of a chunk can have held a block before. They are free
    /// only where malloc can give them out.
    #[test]
    fn the_padding_of_a_block_is_not_bloat() {
        // A block of 8 bytes in a chunk of 32: the last 16 bytes hold nothing.
        let look = drawn_among_blocks(8, 32, ARENA + 0x1020, 16);
        assert_eq!(look.hue, Hue::NoBlock);
        // A chunk of 32 bytes in the place of one of 64: the rest is free.
        let look = drawn_among_blocks(8, 64, ARENA + 0x1030, 16);
        assert_eq!(look.hue, Hue::Bloat);
    }

    /// Two pages in use between a guard page and address space kept for
    /// later, all of it mapped by one function of the program.
    #[test]
    fn memory_without_access_colors_only_a_cell_that_holds_nothing_else() {
        let mut app = App::new(TargetSummary::default());
        let traced = |body| Event::new(1, Source::Ebpf, body);
        let map = |start, end, perms: &str| {
            let perms = Perms::parse(perms).unwrap();
            let kind = classify(perms, 0, None);
            let vma = Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, name: None, kind };
            traced(Body::Map { vma: Box::new(vma), stack: 1 })
        };
        let (used, kept, end) = (ARENA + 0x1000, ARENA + 0x3000, ARENA + 0x10_0000);
        let runs = vec![PageRun { start: used, end: kept, flags: PageFlags(PageFlags::PRESENT) }];
        for event in [
            traced(Body::HeapTraced { from_start: true }),
            traced(Body::StackNames { id: 1, names: vec!["make_pool()".into()] }),
            map(ARENA, used, "---p"),
            map(used, kept, "rw-p"),
            map(kept, end, "---p"),
            Event::new(2, Source::PageScan, Body::PageRuns { start: ARENA, end, runs }),
        ] {
            app.apply_live(event);
        }
        let mut hue = |mode, bytes| {
            (app.color_mode, app.grid.bytes_per_cell) = (mode, bytes);
            let mut painter = Painter::new(&app);
            let (geom, mut cells) = (Geometry::new(bytes, 1), Vec::new());
            summarize_row(app.view(), ARENA, geom, |v| painter.class_of(v), |v| painter.is_allocator(v), &mut cells);
            painter.look(ARENA, &cells[0]).unwrap().hue
        };
        let all = end - ARENA;
        assert_eq!(hue(ColorMode::Kind, all), Hue::Kind(VmaKind::Anon));
        assert_eq!(hue(ColorMode::Pages, all), Hue::Page(PageState::Anon));
        assert_eq!(site_of(&hue(ColorMode::Site, all)), "make_pool()");
        // The guard page alone.
        assert_eq!(hue(ColorMode::Kind, 0x1000), Hue::Kind(VmaKind::Guard));
        assert_eq!(hue(ColorMode::Pages, 0x1000), Hue::Page(PageState::Absent));
        assert_eq!(hue(ColorMode::Site, 0x1000), Hue::NoBlock);
    }

    /// An arena in use for 132 KiB when /proc was read, and a block that the agent
    /// has reported since, behind these.
    #[test]
    fn a_block_in_the_reserved_rest_of_an_arena_says_that_it_grew() {
        let mut app = App::new(TargetSummary::default());
        let (rest, end) = (ARENA + 0x2_1000, ARENA + mlv_core::arena::ARENA_SIZE);
        let map = |start, end, perms: &str| {
            let perms = Perms::parse(perms).unwrap();
            let kind = classify(perms, 0, None);
            Body::map(Vma { start, end, perms, offset: 0, dev: (0, 0), inode: 0, name: None, kind })
        };
        for (source, body) in [
            (Source::Agent, Body::HeapTraced { from_start: true }),
            (Source::ProcPoll, map(ARENA, rest, "rw-p")),
            (Source::ProcPoll, map(rest, end, "---p")),
            (Source::Agent, Body::Alloc { addr: rest + 0x10, size: 0x800, stack: 1 }),
        ] {
            app.apply_live(Event::new(1, source, body));
        }
        app.grid.bytes_per_cell = 0x1000;
        let mut painter = Painter::new(&app);
        let (geom, mut cells) = (Geometry::new(0x1000, 2), Vec::new());
        summarize_row(app.view(), rest, geom, |v| painter.class_of(v), |v| painter.is_allocator(v), &mut cells);
        let hues = [0, 1].map(|i| painter.look(rest + i * 0x1000, &cells[i as usize]).unwrap().hue);
        assert_eq!(hues, [VmaKind::Malloc, VmaKind::Guard].map(Hue::Kind));
    }

    #[test]
    fn objects_are_named_for_the_legend() {
        let mut app = app();
        app.color_mode = ColorMode::Object;
        let vma = app.view().vma_at(0x10000).unwrap().clone();
        let mut p = Painter::new(&app);
        let class = p.class_of(&vma);
        let mut c = cell(4);
        c.dominant = Some(class);
        let look = p.look(0x10000, &c).unwrap();
        assert_eq!(look.hue, Hue::Object { name: "/usr/lib/libdemo.so".into(), slot: 0 });
    }
}
