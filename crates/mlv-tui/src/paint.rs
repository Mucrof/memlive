//! How each cell of the map looks, and a record of what was drawn, so that
//! the legend can explain exactly the colors and glyphs on screen.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use mlv_core::arena::ArenaId;
use mlv_core::cells::CellSummary;
use mlv_core::heap::StackId;
use mlv_core::{Model, Vma};
use ratatui::style::Color;

use crate::app::App;
use crate::heapview::{Solo, call_site_key, site_name};
use crate::palette::{
    ColorMode, Family, HeatAge, Hue, InRam, PageState, Shades, Sharing, SizeClass, kind_from_key, object_key,
};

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
    /// the cell in live blocks.
    LiveBlocks,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fill {
    pub level: FillLevel,
    pub of: FillOf,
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
    /// Allocator memory from before tracing started: drawn hatched.
    pub unknown: bool,
}

impl Look {
    /// Whether the cell is drawn as "not scanned yet" (`??`) instead of
    /// with its usual glyph.
    pub fn unscanned(&self) -> bool {
        self.in_ram == Some(InRam::Unscanned) || self.hue == Hue::Page(PageState::Unknown)
    }

    /// The glyph the grid draws in both characters of the cell, before
    /// contours: hatching, `?` or the bar.
    pub fn glyph(&self) -> &'static str {
        if self.unknown {
            "╱"
        } else if self.unscanned() {
            "?"
        } else {
            self.fill.map_or("█", |f| f.level.glyph())
        }
    }
}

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
    /// those of the mappings pointers point into.
    pub hex: bool,
    /// Bars drawn that show the share of a cell in live blocks (in the
    /// allocator's memory) rather than its mapped share.
    pub heap_glyphs: bool,
    /// `╱╱`: allocator memory from before tracing.
    pub hatched: bool,
    /// `??`: not scanned yet.
    pub unscanned: bool,
    /// `▸◂`: a thread's stack pointer.
    pub stack_pointers: bool,
    /// `<>`: the watched cell.
    pub watched: bool,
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
    bytes_per_cell: u64,
    shades: Shades,
    /// Names of the objects seen by [`Painter::class_of`], by class key.
    objects: RefCell<HashMap<u64, Arc<str>>>,
    /// Whether each mapping drawn is allocator memory, by its start
    /// ([`Painter::is_allocator`]).
    allocator: RefCell<HashMap<u64, bool>>,
    sites: HashMap<StackId, Arc<str>>,
    /// The function of the call site of a stack that changed the address
    /// space, if it has one, computed once per frame.
    call_sites: HashMap<StackId, Option<Arc<str>>>,
    /// Each pool's name as the legend shows it.
    pool_names: HashMap<Arc<str>, Arc<str>>,
    arenas: HashMap<u64, ArenaId>,
    /// The moment shown, against which write heat is measured.
    now: u64,
    pub seen: Seen,
}

impl<'a> Painter<'a> {
    pub fn new(app: &'a App) -> Painter<'a> {
        let view = app.view();
        Painter {
            app,
            view,
            shading: residency_shown(app),
            bars: app.grid.bars && !app.grid.dense,
            bytes_per_cell: app.grid.bytes_per_cell,
            shades: Shades::new(app.truecolor),
            objects: RefCell::new(HashMap::new()),
            allocator: RefCell::new(HashMap::new()),
            sites: HashMap::new(),
            call_sites: HashMap::new(),
            pool_names: HashMap::new(),
            arenas: HashMap::new(),
            now: app.playhead(),
            seen: Seen::default(),
        }
    }

    /// The class key of a mapping, for `mlv_core::cells::summarize_row`.
    pub fn class_of(&self, vma: &Vma) -> u64 {
        let key = self.app.color_mode.class_of(vma);
        if self.app.color_mode == ColorMode::Object
            && let Some(name) = &vma.name
        {
            self.objects.borrow_mut().entry(key).or_insert_with(|| name.clone());
        }
        key
    }

    /// Whether `vma` is allocator memory, for `mlv_core::cells::summarize_row`:
    /// asked once per mapping in a frame, since finding out can mean looking
    /// for a live block in all of a large mapping.
    pub fn is_allocator(&self, vma: &Vma) -> bool {
        *self.allocator.borrow_mut().entry(vma.start).or_insert_with(|| self.view.arena_of(vma).is_some())
    }

    /// The look of the cell at `addr`, or `None` if nothing is mapped there.
    /// Records the hue and the residency step for the legend, and the look
    /// of the cursor's cell for the inspector.
    pub fn look(&mut self, addr: u64, cell: &CellSummary) -> Option<Look> {
        let class = cell.dominant?;
        let mapped_pages = cell.mapped_pages();
        let hue = match self.app.color_mode {
            ColorMode::Kind => Hue::Kind(kind_from_key(class)),
            ColorMode::Perms => Hue::Perms(class),
            ColorMode::Object => match self.objects.borrow().get(&class).cloned() {
                Some(name) => Hue::Object { slot: self.slot(Family::Object, class), name },
                None => Hue::Anonymous,
            },
            ColorMode::Pages => Hue::Page(PageState::dominant(&cell.pages, mapped_pages)),
            ColorMode::Writes => Hue::Written(HeatAge::of(cell.written, self.now)),
            // A cell seen used lately says so even if it is not watched any
            // more; one never seen used is cold only if it was watched.
            ColorMode::Accesses => match HeatAge::of(cell.accessed, self.now) {
                HeatAge::Older if !cell.access_tracked => Hue::NotTracked,
                age => Hue::Accessed(age),
            },
            ColorMode::Sharing => Sharing::dominant(&cell.sharing).map_or(Hue::NotTracked, Hue::Shared),
            ColorMode::Site
            | ColorMode::Thread
            | ColorMode::Arena
            | ColorMode::Age
            | ColorMode::Size
            | ColorMode::Diff => self.heap_hue(addr, cell),
        };
        let base = hue.rgb();
        let in_ram = (self.shading && hue.shows_residency()).then(|| InRam::of(&cell.pages, mapped_pages));
        let shades = self.shades.of(base);
        let step = in_ram.unwrap_or(InRam::All);
        if let Some(step) = in_ram {
            self.seen.steps.insert(step);
        }
        let fill = self.bars.then(|| self.fill(cell, &hue));
        let look =
            Look { base, rgb: shades.rgb(step), color: shades.color(step), in_ram, fill, unknown: cell.unknown, hue };
        *self.seen.hues.entry(look.hue.clone()).or_default() += 1;
        if self.app.grid.cursor == Some(addr) && self.app.hex.is_none() {
            self.seen.cursor = Some(look.clone());
        }
        Some(look)
    }

    /// The bar of a cell: its share in live blocks inside the allocator's
    /// memory while allocations are traced, where that tells more than "all
    /// of it is mapped", and its mapped share elsewhere. Bloat has no live
    /// block by definition, and memory that shrank since the baseline often
    /// has none left: their bar shows the mapped share, so that they are
    /// solid patches of color rather than dots.
    fn fill(&self, cell: &CellSummary, hue: &Hue) -> Fill {
        let heap = cell.heap_like && !cell.unknown && !matches!(hue, Hue::Bloat | Hue::Shrank);
        let (of, bytes) = if heap { (FillOf::LiveBlocks, cell.heap.allocated) } else { (FillOf::Mapped, cell.mapped) };
        Fill { level: FillLevel::of(bytes as f64 / self.bytes_per_cell as f64), of }
    }

    /// In the heap modes: what the blocks of the cell are, or why it has
    /// none to color.
    fn heap_hue(&mut self, addr: u64, cell: &CellSummary) -> Hue {
        let app = self.app;
        let h = &cell.heap;
        // A pool the program names (include/memlive.h) is what its blocks
        // are: it wins over the block from malloc or the mapping that
        // holds it, and gets a color of its own.
        if app.color_mode == ColorMode::Site
            && let Some(name) = self.pool_in(addr)
        {
            if let Some(Solo::Site(solo)) = &app.solo
                && *name != **solo
            {
                return Hue::SoloOther;
            }
            return Hue::Site { slot: self.slot(Family::Site, object_key(&name)), name };
        }
        if app.color_mode == ColorMode::Diff {
            let Some(baseline) = app.diff.as_ref() else { return Hue::NoBlock };
            let then = baseline.heap.summary(addr, addr.saturating_add(app.grid.bytes_per_cell)).allocated;
            return match h.allocated.cmp(&then) {
                _ if h.allocated == 0 && then == 0 && cell.unknown => Hue::UnknownHeap,
                _ if h.allocated == 0 && then == 0 => Hue::NoBlock,
                std::cmp::Ordering::Greater => Hue::Grew,
                std::cmp::Ordering::Less => Hue::Shrank,
                std::cmp::Ordering::Equal => Hue::Same,
            };
        }
        if h.allocated == 0 {
            if cell.unknown {
                return Hue::UnknownHeap;
            }
            // Free in the allocator, yet in RAM.
            if cell.heap_like && h.known_free > 0 && cell.pages.resident() > 0 {
                return Hue::Bloat;
            }
            // Outside the allocator, memory a traced call mapped is the
            // code's that mapped it, as a block is the code's that
            // allocated it.
            if app.color_mode == ColorMode::Site
                && !cell.heap_like
                && let Some(name) = self.mapped_by(addr)
            {
                if let Some(Solo::Site(solo)) = &app.solo
                    && *name != **solo
                {
                    return Hue::SoloOther;
                }
                return Hue::Site { slot: self.slot(Family::Site, object_key(&name)), name };
            }
            return Hue::NoBlock;
        }
        if let Some(solo) = &app.solo {
            let keep = match solo {
                Solo::Site(name) => *self.site(h.top_stack) == **name,
                Solo::Thread(tid) => h.top_tid == *tid,
            };
            if !keep {
                return Hue::SoloOther;
            }
        }
        // Found by a heap walk: no site, no thread and no time of birth to
        // color by (its size is known).
        let untraced = matches!(h.top_stack, mlv_core::heap::WALKED | mlv_core::heap::TCACHE_STRUCT);
        if untraced && matches!(app.color_mode, ColorMode::Site | ColorMode::Thread | ColorMode::Age) {
            return Hue::Untraced;
        }
        match app.color_mode {
            ColorMode::Age | ColorMode::Size => {
                let end = addr.saturating_add(self.bytes_per_cell);
                match self.view.heap().largest_block(addr, end) {
                    Some((_, al)) if app.color_mode == ColorMode::Age => {
                        Hue::Born(HeatAge::since(al.born_ns, self.now))
                    }
                    Some((_, al)) => Hue::Sized(SizeClass::of(al.size)),
                    None => Hue::NoBlock,
                }
            }
            ColorMode::Thread => Hue::Thread { tid: h.top_tid, slot: self.slot(Family::Thread, h.top_tid as u64) },
            ColorMode::Arena => {
                // The brk heap has a color of its own and takes no slot.
                let slot = match self.arena(cell.owner) {
                    ArenaId::Main => 0,
                    ArenaId::At(base) => self.slot(Family::Arena, base),
                    ArenaId::OnTheirOwn => self.slot(Family::Arena, 1),
                };
                Hue::Arena { id: self.arena(cell.owner), slot }
            }
            _ => {
                let name = self.site(h.top_stack);
                Hue::Site { slot: self.slot(Family::Site, object_key(&name)), name }
            }
        }
    }

    /// The pool holding most of the cell at `addr`, by its name as the
    /// legend shows it ("pool frames"), if the program names pools.
    fn pool_in(&mut self, addr: u64) -> Option<Arc<str>> {
        let heap = self.view.heap();
        if heap.pools().is_empty() {
            return None;
        }
        let end = addr.saturating_add(self.bytes_per_cell);
        let mut bytes: Vec<(&Arc<str>, u64)> = Vec::new();
        for (a, b) in heap.pool_blocks_in(addr, end) {
            let inside = (a + b.size.max(1)).min(end).saturating_sub(a.max(addr));
            match bytes.iter_mut().find(|(p, _)| **p == b.pool) {
                Some((_, n)) => *n += inside,
                None => bytes.push((&b.pool, inside)),
            }
        }
        let (pool, _) = bytes.into_iter().max_by_key(|(_, n)| *n)?;
        Some(self.pool_names.entry(pool.clone()).or_insert_with(|| format!("pool {pool}").into()).clone())
    }

    /// The color slot of a key: the first keys drawn get the colors
    /// farthest apart, and keep them for the session.
    fn slot(&self, family: Family, key: u64) -> u32 {
        self.app.keyed.borrow_mut().slot(family, key)
    }

    fn site(&mut self, stack: StackId) -> Arc<str> {
        let heap = self.view.heap();
        self.sites.entry(stack).or_insert_with(|| site_name(heap, stack).into()).clone()
    }

    /// The function that mapped the first memory of the cell at `addr`
    /// that a traced call made, if its call site is known. Only memory the
    /// program can use counts: not a reservation without access (glibc
    /// reserves 64 MiB for each arena, and makes it usable as the arena
    /// grows), nor memlive's own rings in a launched program.
    fn mapped_by(&mut self, addr: u64) -> Option<Arc<str>> {
        let view = self.view;
        let o = view.origins_in(addr, addr.saturating_add(self.bytes_per_cell)).next()?;
        let v = view.vma_at(o.start.max(addr))?;
        let usable = v.perms.read || v.perms.write || v.perms.exec;
        if !usable || v.name.as_deref().is_some_and(|n| n.starts_with("/memfd:memlive")) {
            return None;
        }
        self.call_sites.entry(o.stack).or_insert_with(|| call_site_key(view, o.stack).map(Arc::from)).clone()
    }

    /// The arena of the mapping starting at `owner`. Blocks outside any
    /// arena count as mapped on their own.
    fn arena(&mut self, owner: Option<u64>) -> ArenaId {
        let Some(start) = owner else { return ArenaId::OnTheirOwn };
        let view = self.view;
        *self
            .arenas
            .entry(start)
            .or_insert_with(|| view.vma_at(start).and_then(|v| view.arena_of(v)).unwrap_or(ArenaId::OnTheirOwn))
    }
}

/// Whether shades show residency in the current view.
pub fn residency_shown(app: &App) -> bool {
    app.grid.shading && app.color_mode != ColorMode::Pages && !app.view().residency().is_empty()
}

/// Whether bars show the fill of cells in the current view.
pub fn bars_shown(app: &App) -> bool {
    app.grid.bars && !app.grid.dense && app.hex.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TargetSummary;
    use mlv_core::pages::{PageCounts, PageFlags, PageRun};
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
        assert_eq!(look.fill, Some(Fill { level: FillLevel::Half, of: FillOf::Mapped }));
        assert_eq!(look.glyph(), "▄");
        assert_eq!(look.in_ram, Some(InRam::All), "both mapped pages are in RAM: the bar is not a shade");
        app.grid.bars = false;
        let mut p = Painter::new(&app);
        let look = p.look(0x10000, &half).unwrap();
        assert_eq!((look.fill, look.glyph()), (None, "█"));
        app.grid.bars = true;
        app.grid.dense = true;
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
