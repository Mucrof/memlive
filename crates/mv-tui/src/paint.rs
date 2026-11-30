//! How each cell of the map looks, and a record of what was drawn, so that
//! the legend can explain exactly the colors and glyphs on screen.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use mv_core::arena::ArenaId;
use mv_core::cells::CellSummary;
use mv_core::heap::StackId;
use mv_core::{Model, Vma};
use ratatui::style::Color;

use crate::app::App;
use crate::heapview::{Solo, site_name};
use crate::palette::{ColorMode, Family, Hue, InRam, PageState, Shades, kind_from_key, object_key};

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
}

impl Look {
    /// Whether the cell is drawn as "not scanned yet" (`??`) instead of
    /// with its usual glyph.
    pub fn unscanned(&self) -> bool {
        self.in_ram == Some(InRam::Unscanned) || self.hue == Hue::Page(PageState::Unknown)
    }
}

/// What a frame drew, for the legend.
#[derive(Debug, Default)]
pub struct Seen {
    /// Every hue drawn, with the number of cells of it.
    pub hues: HashMap<Hue, u64>,
    /// Residency steps drawn.
    pub steps: HashSet<InRam>,
    /// The hex view drew this frame instead of the grid: its colors are
    /// those of the mappings pointers point into.
    pub hex: bool,
    /// Glyphs drawn: the share of a cell in live blocks (in the allocator's
    /// memory) rather than its mapped share.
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
    shades: Shades,
    /// Names of the objects seen by [`Painter::class_of`], by class key.
    objects: RefCell<HashMap<u64, Arc<str>>>,
    sites: HashMap<StackId, Arc<str>>,
    arenas: HashMap<u64, ArenaId>,
    pub seen: Seen,
}

impl<'a> Painter<'a> {
    pub fn new(app: &'a App) -> Painter<'a> {
        let view = app.view();
        Painter {
            app,
            view,
            shading: residency_shown(app),
            shades: Shades::new(app.truecolor),
            objects: RefCell::new(HashMap::new()),
            sites: HashMap::new(),
            arenas: HashMap::new(),
            seen: Seen::default(),
        }
    }

    /// The class key of a mapping, for `mv_core::cells::summarize_row`.
    pub fn class_of(&self, vma: &Vma) -> u64 {
        let key = self.app.color_mode.class_of(vma);
        if self.app.color_mode == ColorMode::Object
            && let Some(name) = &vma.name
        {
            self.objects.borrow_mut().entry(key).or_insert_with(|| name.clone());
        }
        key
    }

    /// The look of the cell at `addr`, or `None` if nothing is mapped there.
    /// Records the hue and the residency step for the legend.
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
            ColorMode::Site | ColorMode::Thread | ColorMode::Arena | ColorMode::Diff => self.heap_hue(addr, cell),
        };
        let base = hue.rgb();
        let in_ram = (self.shading && hue.shows_residency()).then(|| InRam::of(&cell.pages, mapped_pages));
        let shades = self.shades.of(base);
        let step = in_ram.unwrap_or(InRam::All);
        if let Some(step) = in_ram {
            self.seen.steps.insert(step);
        }
        *self.seen.hues.entry(hue.clone()).or_default() += 1;
        Some(Look { hue, base, rgb: shades.rgb(step), color: shades.color(step), in_ram })
    }

    /// In the heap modes: what the blocks of the cell are, or why it has
    /// none to color.
    fn heap_hue(&mut self, addr: u64, cell: &CellSummary) -> Hue {
        let app = self.app;
        let h = &cell.heap;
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
        match app.color_mode {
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

    /// The color slot of a key: the first keys drawn get the colors
    /// farthest apart, and keep them for the session.
    fn slot(&self, family: Family, key: u64) -> u32 {
        self.app.keyed.borrow_mut().slot(family, key)
    }

    fn site(&mut self, stack: StackId) -> Arc<str> {
        let heap = self.view.heap();
        self.sites.entry(stack).or_insert_with(|| site_name(heap, stack).into()).clone()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TargetSummary;
    use mv_core::pages::{PageCounts, PageFlags, PageRun};
    use mv_core::vma::classify;
    use mv_core::{Body, Event, Perms, Source};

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
        app.apply_live(Event::new(0, Source::ProcPoll, Body::Map(vma)));
        app
    }

    fn cell(present: u64) -> CellSummary {
        CellSummary {
            mapped: 0x4000,
            dominant: Some(mv_core::VmaKind::Data as u64),
            mappings: 1,
            owner: Some(0x10000),
            pages: PageCounts { known: 4, present, ..Default::default() },
            ..Default::default()
        }
    }

    #[test]
    fn shade_follows_residency_in_three_steps() {
        let mut app = app();
        let runs = vec![PageRun { start: 0x10000, end: 0x11000, flags: PageFlags(PageFlags::PRESENT) }];
        app.apply_live(Event::new(1, Source::PageScan, Body::PageRuns { start: 0x10000, end: 0x20000, runs }));
        let mut p = Painter::new(&app);
        let all = p.look(0x10000, &cell(4)).unwrap();
        let some = p.look(0x10000, &cell(1)).unwrap();
        let none = p.look(0x10000, &cell(0)).unwrap();
        assert_eq!(all.rgb, all.base);
        assert_eq!((some.in_ram, none.in_ram), (Some(InRam::Some), Some(InRam::None)));
        assert_eq!((some.rgb, none.rgb), (InRam::Some.apply(all.base), InRam::None.apply(all.base)));
        let (r, g, b) = none.rgb;
        assert_eq!(none.color, Color::Rgb(r, g, b));
        assert_eq!(p.seen.hues.get(&Hue::Kind(mv_core::VmaKind::Data)), Some(&3));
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
