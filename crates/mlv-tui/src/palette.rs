//! Colors of the map and what they mean.
//!
//! A cell shows three things at once, each through its own channel, so that
//! none of them can be mistaken for another:
//!
//! - **Color**: what the memory is, as the color mode (`c`) sees it. Every
//!   color drawn stands for one [`Hue`], and the legend lists the hues on
//!   screen with their meaning.
//! - **Shade**: how much of the cell is in RAM ([`InRam`]), in three steps
//!   of the same color: all of it, some of it, none of it. The steps are
//!   darker versions of the color in OKLCH, a color space whose lightness
//!   matches what the eye sees, with the color's hue and saturation kept: a
//!   blue cell not in RAM is navy, not gray. The page-state mode shows
//!   residency as colors instead, and the grays of the heap modes (memory
//!   without a live block) have no shades. `o` turns shading off.
//! - **Shape**: how much of the cell is mapped, or in the allocator's memory
//!   while allocations are traced, how much of it is in live blocks, as the
//!   height of a bar (`paint::FillLevel`). A bar is the cell's color, never
//!   a darker version of it, so a short bar cannot be read as "less in
//!   RAM". `f` turns the bars off.
//!
//! Red is the cursor's alone, and magenta stands for bloat: the colors that
//! are spread over many keys (files, sites, threads, arenas) avoid both.
//! Those are handed out in the order the keys are first drawn
//! ([`KeyedHues`]), as far apart as the remaining hues allow, at one
//! lightness in OKLCH, so that no key looks like a darker shade of another.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use mlv_core::arena::ArenaId;
use mlv_core::pages::PageCounts;
use mlv_core::{Perms, Vma, VmaKind};
use ratatui::style::Color;

/// What the hue of a cell means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorMode {
    /// What the mapping is used for (code, heap, stack, ...). The default.
    Kind,
    /// The access permissions.
    Perms,
    /// Which file (or pseudo-name) backs the mapping: every library gets its
    /// own color, so the boundaries between objects stand out.
    Object,
    /// The state of the pages: resident anonymous memory, page cache, huge
    /// pages, the zero page, swapped, untouched or not yet scanned.
    Pages,
    /// How recently each cell was written (write heat). While it is shown live,
    /// memlive clears the program's soft-dirty bits every second and sees
    /// which pages are written again, which costs the program a page fault per
    /// page it writes per second.
    Writes,
    /// How recently each cell was read or written (access heat). While it is
    /// shown live, memlive marks the pages in view idle every second and reads
    /// back which were used since, through the kernel's idle page tracking;
    /// that needs root.
    Accesses,
    /// Which pages share their frame of physical memory with other mappings
    /// (the copy-on-write view): after a fork, the parent's pages with the
    /// child, until one of them writes and copies them.
    Sharing,
    /// Heap blocks by allocation site (the code that asked for them), and
    /// other memory that a traced call mapped by the code that mapped it; the
    /// rest is gray. Needs allocation tracing, or a tracer that sees the
    /// address space's system calls.
    Site,
    /// Heap blocks by the thread that allocated them.
    Thread,
    /// Heap blocks by allocator arena: the brk heap, each of glibc's
    /// per-thread arenas, and blocks mapped on their own.
    Arena,
    /// Heap blocks by how long ago they were allocated: a cell takes its
    /// largest block's age, in the heat modes' colors from orange (the last
    /// second) to blue (over a minute).
    Age,
    /// Heap blocks by size class, in the same colors from orange (up to
    /// 64 bytes) to blue (over 128 KiB).
    Size,
    /// Heap memory compared with a baseline taken with `d`.
    Diff,
}

/// What a session can tell of the program's memory: it decides which modes `c` offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Known {
    /// The heap's blocks, from tracing or from a heap walk.
    pub heap: bool,
    /// Which code made some of the memory, from a tracer.
    pub calls: bool,
    /// Which pages were written lately: the kernel keeps soft-dirty bits.
    pub writes: bool,
    /// Which pages were used lately: the kernel tells memlive, which needs root.
    pub accesses: bool,
}

impl ColorMode {
    /// The mode after this one in the order `c` goes through. The heap
    /// modes come only while allocations are traced (`heap`), except the
    /// site mode, which also comes when a tracer said which code made some
    /// memory (`calls`); the diff mode only through `d`. Every mode leads
    /// to `Kind` in the end.
    pub fn next(self, heap: bool, calls: bool) -> ColorMode {
        match self {
            ColorMode::Kind => ColorMode::Perms,
            ColorMode::Perms => ColorMode::Object,
            ColorMode::Object => ColorMode::Pages,
            ColorMode::Pages => ColorMode::Writes,
            ColorMode::Writes => ColorMode::Accesses,
            ColorMode::Accesses => ColorMode::Sharing,
            ColorMode::Sharing if heap || calls => ColorMode::Site,
            ColorMode::Site if heap => ColorMode::Thread,
            ColorMode::Thread => ColorMode::Arena,
            ColorMode::Arena => ColorMode::Age,
            ColorMode::Age => ColorMode::Size,
            _ => ColorMode::Kind,
        }
    }

    /// The modes `c` goes through, from `Kind`, in order: those that have
    /// something to show in a session that knows `known`.
    pub fn cycle(known: Known) -> Vec<ColorMode> {
        let mut modes = vec![ColorMode::Kind];
        let mut mode = ColorMode::Kind.next(known.heap, known.calls);
        while mode != ColorMode::Kind {
            let shows = match mode {
                ColorMode::Writes => known.writes,
                ColorMode::Accesses => known.accesses,
                _ => true,
            };
            if shows {
                modes.push(mode);
            }
            mode = mode.next(known.heap, known.calls);
        }
        modes
    }

    /// The mode `c` goes to from this one, or with `forward` false the mode
    /// `C` goes back to: the next or the previous in [`ColorMode::cycle`],
    /// from the last round to the first. So `C` undoes `c`.
    ///
    /// A mode outside the cycle stands just before the first mode of the
    /// cycle that [`ColorMode::next`] leads it to. Such a mode is the diff,
    /// which only `d` shows, or a heap mode at a moment before allocations
    /// were traced.
    pub fn step(self, known: Known, forward: bool) -> ColorMode {
        let cycle = ColorMode::cycle(known);
        let n = cycle.len();
        let place = |mode: ColorMode| cycle.iter().position(|m| *m == mode);
        // The places of the modes before and after this one.
        let (before, after) = match place(self) {
            Some(i) => (i + n - 1, i + 1),
            None => {
                // `next` leads every mode to `Kind`, the first of the cycle.
                let mut ahead = self.next(known.heap, known.calls);
                let i = loop {
                    match place(ahead) {
                        Some(i) => break i,
                        None => ahead = ahead.next(known.heap, known.calls),
                    }
                };
                (i + n - 1, i)
            }
        };
        cycle[if forward { after } else { before } % n]
    }

    /// The modes of a session opened from a core file, which says nothing of
    /// pages in RAM nor of who allocated a block: the heap's only once it was
    /// walked (`heap`).
    pub fn of_a_core(heap: bool) -> Vec<ColorMode> {
        let mut modes = vec![ColorMode::Kind, ColorMode::Perms, ColorMode::Object];
        if heap {
            modes.extend([ColorMode::Arena, ColorMode::Size]);
        }
        modes
    }

    /// The mode after this one in `cycle`, or before it, from the last round to
    /// the first; the first for a mode outside it.
    pub fn step_in(self, cycle: &[ColorMode], forward: bool) -> ColorMode {
        let n = cycle.len();
        match cycle.iter().position(|m| *m == self) {
            Some(i) => cycle[(i + if forward { 1 } else { n - 1 }) % n],
            None => cycle[0],
        }
    }

    /// Whether a collector works only while the mode is shown: write heat,
    /// access heat and the copy-on-write scan.
    pub fn collected(self) -> bool {
        matches!(self, ColorMode::Writes | ColorMode::Accesses | ColorMode::Sharing)
    }

    /// Whether the mode colors heap blocks rather than mappings.
    pub fn is_heap(self) -> bool {
        matches!(
            self,
            ColorMode::Site | ColorMode::Thread | ColorMode::Arena | ColorMode::Age | ColorMode::Size | ColorMode::Diff
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            ColorMode::Kind => "kind",
            ColorMode::Perms => "permissions",
            ColorMode::Object => "mapped file",
            ColorMode::Pages => "page state",
            ColorMode::Writes => "recent writes",
            ColorMode::Accesses => "recent accesses",
            ColorMode::Sharing => "sharing (copy-on-write)",
            ColorMode::Site => "allocation site",
            ColorMode::Thread => "allocating thread",
            ColorMode::Arena => "arena",
            ColorMode::Age => "block age",
            ColorMode::Size => "block size",
            ColorMode::Diff => "change since the baseline",
        }
    }

    /// The class key that `mlv_core::cells::summarize_row` aggregates by.
    /// The page-state and heap modes color by other things and use the kind
    /// only to pick the dominant mapping.
    pub fn class_of(self, vma: &Vma) -> u64 {
        match self {
            ColorMode::Perms => perms_key(vma.perms),
            // 0 is reserved for unnamed anonymous memory; every named object
            // gets an odd hash, so it can never collide with that.
            ColorMode::Object => match vma.name.as_deref() {
                None => 0,
                Some(name) => object_key(name),
            },
            _ => vma.kind as u64,
        }
    }
}

/// The class key of a named object.
pub fn object_key(name: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    name.hash(&mut h);
    h.finish() | 1
}

/// What a color stands for: one entry of the legend.
///
/// The variant order is the legend's order for the fixed palettes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Hue {
    Kind(VmaKind),
    /// Permissions, as [`perms_key`] encodes them.
    Perms(u64),
    /// Unnamed anonymous memory, in the per-object mode.
    Anonymous,
    /// A backing file or pseudo-name. `slot` (from [`KeyedHues`]) picks the
    /// color, here and in the other keyed hues.
    Object {
        name: Arc<str>,
        slot: u32,
    },
    Page(PageState),
    /// An allocation site, by name.
    Site {
        name: Arc<str>,
        slot: u32,
    },
    Thread {
        tid: u32,
        slot: u32,
    },
    Arena {
        id: ArenaId,
        slot: u32,
    },
    /// Age mode: when the cell's largest block was allocated. Listed before
    /// the heap modes' special colors, as what the mode is about.
    Born(HeatAge),
    /// Size mode: the size class of the cell's largest block.
    Sized(SizeClass),
    /// Heap modes: memory the allocator has free but that is still in RAM,
    /// the reason RSS does not drop after free.
    Bloat,
    /// Heap modes: allocator memory that may be in use, for all that memlive knows. It
    /// is from before tracing started, or some blocks are left out. Drawn hatched.
    UnknownHeap,
    /// Site and thread modes: blocks tracing did not see allocated, which a
    /// heap walk found: allocated before tracing started (from an unknown
    /// place, by an unknown thread), or glibc's own per-thread caches.
    Untraced,
    /// Heap modes: memory without a live block. Not shaded.
    NoBlock,
    /// Solo: blocks of other sites or threads. Not shaded.
    SoloOther,
    /// Diff: more live bytes than at the baseline.
    Grew,
    /// Diff: fewer live bytes than at the baseline.
    Shrank,
    /// Diff: as many live bytes as at the baseline.
    Same,
    /// Write heat: how long ago the cell was last seen written.
    Written(HeatAge),
    /// Access heat: how long ago the cell was last seen read or written.
    Accessed(HeatAge),
    /// Access heat: no page of the cell could be told about (none in RAM,
    /// or all shared with other processes), nor was one seen used lately.
    /// The copy-on-write view: no page of the cell in RAM, as far as the
    /// latest scans saw.
    NotTracked,
    /// The copy-on-write view: how most of the cell's pages in RAM are
    /// shared.
    Shared(Sharing),
}

/// The size classes the size mode colors, from small to large: up to 64
/// bytes (a few of malloc's 16-byte granules), up to 1 KiB, up to 128 KiB
/// (glibc's first threshold for mapping a block on its own), and larger.
/// They take the heat modes' colors in order, from orange to blue, chosen
/// over colors of their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SizeClass {
    Tiny,
    Small,
    Medium,
    Large,
}

impl SizeClass {
    pub fn of(size: u64) -> SizeClass {
        match size {
            0..=64 => SizeClass::Tiny,
            65..=1024 => SizeClass::Small,
            1025..=131_072 => SizeClass::Medium,
            _ => SizeClass::Large,
        }
    }

    pub fn rgb(self) -> (u8, u8, u8) {
        match self {
            SizeClass::Tiny => HeatAge::Second.rgb(),
            SizeClass::Small => HeatAge::TenSeconds.rgb(),
            SizeClass::Medium => HeatAge::Minute.rgb(),
            SizeClass::Large => HeatAge::Older.rgb(),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SizeClass::Tiny => "blocks up to 64 B",
            SizeClass::Small => "blocks of 65 B to 1 KiB",
            SizeClass::Medium => "blocks of 1 KiB to 128 KiB",
            SizeClass::Large => "blocks over 128 KiB",
        }
    }
}

/// How widely a cell's pages in RAM share their frames, in the steps the
/// copy-on-write view colors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Sharing {
    /// Mapped by this process alone.
    Private,
    /// Shared with one other mapping: a forked child, typically.
    WithOne,
    /// Shared with two or more other mappings.
    WithMore,
    /// Shared, how widely unknown: without root, or for frames the kernel
    /// keeps no count of (the zero page).
    Shared,
}

impl Sharing {
    /// The class most of the counted pages are in, if any page is.
    pub fn dominant(c: &mlv_core::pages::SharingCounts) -> Option<Sharing> {
        let classes = [
            (c.private, Sharing::Private),
            (c.with_one, Sharing::WithOne),
            (c.with_more, Sharing::WithMore),
            (c.shared, Sharing::Shared),
        ];
        classes.into_iter().filter(|(n, _)| *n > 0).max_by_key(|(n, _)| *n).map(|(_, s)| s)
    }

    pub fn rgb(self) -> (u8, u8, u8) {
        match self {
            Sharing::Private => (90, 150, 220),
            Sharing::WithOne => (240, 150, 40),
            Sharing::WithMore => (190, 100, 210),
            Sharing::Shared => (220, 200, 90),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Sharing::Private => "private: only in this process",
            Sharing::WithOne => "shared with 1 other (after a fork)",
            Sharing::WithMore => "shared with several mappings",
            Sharing::Shared => "shared, unknown with how many",
        }
    }
}

/// How long ago a cell was last seen written (or used), in the steps the
/// heat modes color. Hues from hot to cold, none of them red (the
/// cursor's).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HeatAge {
    Second,
    TenSeconds,
    Minute,
    /// More than a minute ago, or never while write heat was collected.
    Older,
}

impl HeatAge {
    /// The newest step of the heat modes: a cell written or used up to this
    /// long ago. Heat is collected in rounds, so it reaches a little over a
    /// second.
    pub const HEAT_RECENT_NS: u64 = 1_500_000_000;
    /// The newest step of the age mode: a block allocated up to a second ago.
    pub const AGE_RECENT_NS: u64 = 1_000_000_000;
    /// Where the two older steps end, for both.
    const OLDER_NS: [u64; 2] = [10_000_000_000, 60_000_000_000];

    pub fn of(written: Option<u64>, now: u64) -> HeatAge {
        match written.map(|t| now.saturating_sub(t)) {
            Some(ns) if ns <= Self::HEAT_RECENT_NS => HeatAge::Second,
            Some(ns) if ns <= Self::OLDER_NS[0] => HeatAge::TenSeconds,
            Some(ns) if ns <= Self::OLDER_NS[1] => HeatAge::Minute,
            _ => HeatAge::Older,
        }
    }

    /// When something of time `t`, whose newest step lasts `recent`, moves
    /// on to an older step after `now`; never once it is in the oldest.
    pub fn next_step(t: u64, now: u64, recent: u64) -> Option<u64> {
        [recent, Self::OLDER_NS[0], Self::OLDER_NS[1]]
            .into_iter()
            .map(|end| t.saturating_add(end).saturating_add(1))
            .find(|&at| at > now)
    }

    pub fn rgb(self) -> (u8, u8, u8) {
        match self {
            HeatAge::Second => (255, 150, 40),
            HeatAge::TenSeconds => (235, 215, 70),
            HeatAge::Minute => (110, 200, 120),
            HeatAge::Older => (85, 130, 210),
        }
    }

    /// The step of a block allocated at `born`, at `now`: within the last
    /// second, 10 seconds, minute, or longer ago.
    pub fn since(born: u64, now: u64) -> HeatAge {
        match now.saturating_sub(born) {
            ns if ns <= Self::AGE_RECENT_NS => HeatAge::Second,
            ns if ns <= Self::OLDER_NS[0] => HeatAge::TenSeconds,
            ns if ns <= Self::OLDER_NS[1] => HeatAge::Minute,
            _ => HeatAge::Older,
        }
    }

    /// The step, for a block's age.
    pub fn age_label(self) -> &'static str {
        match self {
            HeatAge::Second => "allocated in the last second",
            HeatAge::TenSeconds => "allocated 1 to 10 s ago",
            HeatAge::Minute => "allocated 10 s to 1 min ago",
            HeatAge::Older => "allocated over a minute ago",
        }
    }

    pub fn label(self, verb: &str) -> String {
        match self {
            HeatAge::Second => format!("{verb} in the last second"),
            HeatAge::TenSeconds => format!("{verb} in the last 10 s"),
            HeatAge::Minute => format!("{verb} in the last minute"),
            HeatAge::Older => format!("not {verb} in the last minute"),
        }
    }
}

impl Hue {
    pub fn rgb(&self) -> (u8, u8, u8) {
        match self {
            Hue::Kind(k) => kind_rgb(*k),
            Hue::Perms(key) => perms_rgb(*key),
            Hue::Anonymous => ANON_OBJECT_RGB,
            Hue::Page(p) => p.rgb(),
            // The brk heap keeps the heap's color of the kind mode.
            Hue::Arena { id: ArenaId::Main, .. } => kind_rgb(VmaKind::Heap),
            Hue::Object { slot, .. } | Hue::Site { slot, .. } | Hue::Thread { slot, .. } | Hue::Arena { slot, .. } => {
                slot_rgb(*slot)
            }
            Hue::Bloat => (225, 70, 225),
            Hue::UnknownHeap => (140, 140, 140),
            // A muted tan: away from the hues sites and threads get (yellow
            // through blue to violet), and from bloat and the cursor.
            Hue::Untraced => (190, 150, 110),
            Hue::NoBlock => (48, 48, 54),
            Hue::SoloOther => (105, 105, 105),
            Hue::Grew => (80, 220, 90),
            Hue::Shrank => (240, 140, 40),
            Hue::Same => (90, 125, 200),
            Hue::Written(age) | Hue::Accessed(age) => age.rgb(),
            Hue::NotTracked => (48, 48, 54),
            Hue::Shared(s) => s.rgb(),
            Hue::Born(age) => age.rgb(),
            Hue::Sized(class) => class.rgb(),
        }
    }

    /// Whether brightness shows residency for this hue. The page states are
    /// residency already, and the grays mean "nothing to color here".
    pub fn shows_residency(&self) -> bool {
        !matches!(self, Hue::Page(_) | Hue::NoBlock | Hue::SoloOther | Hue::UnknownHeap | Hue::NotTracked)
    }

    /// The color slot of one of the many generated colors (a file, a site,
    /// a thread, an arena), `None` for the fixed palettes. Slots are handed
    /// out in the order keys are first drawn, which makes them the
    /// legend's order: it holds still as long as the session.
    pub fn slot(&self) -> Option<u32> {
        match self {
            Hue::Object { slot, .. } | Hue::Site { slot, .. } | Hue::Thread { slot, .. } | Hue::Arena { slot, .. } => {
                Some(*slot)
            }
            _ => None,
        }
    }
}

/// The families of keys that get generated colors; each hands out its own
/// slots, so that the first keys of each are as far apart as possible.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    Object,
    Site,
    Thread,
    Arena,
}

/// Color slots of keys, in the order they were first drawn. A key keeps its
/// slot for the whole session, so its color does not change as the view
/// moves. Hashing keys straight to hues, as earlier versions did, often gave
/// two of a handful of sites nearly the same color.
#[derive(Clone, Debug, Default)]
pub struct KeyedHues {
    slots: HashMap<(Family, u64), u32>,
    next: HashMap<Family, u32>,
}

impl KeyedHues {
    pub fn slot(&mut self, family: Family, key: u64) -> u32 {
        let next = self.next.entry(family).or_default();
        *self.slots.entry((family, key)).or_insert_with(|| {
            *next += 1;
            *next - 1
        })
    }

    /// The colors of files and sites. Their names stay the same in the next run of the
    /// program. Its threads and arenas are others.
    pub fn of_names(&self) -> KeyedHues {
        let named = |family: &Family| matches!(family, Family::Object | Family::Site);
        let slots = self.slots.iter().filter(|((family, _), _)| named(family)).map(|(&key, &slot)| (key, slot));
        let next = self.next.iter().filter(|(family, _)| named(family)).map(|(&family, &next)| (family, next));
        KeyedHues { slots: slots.collect(), next: next.collect() }
    }
}

/// How much of a cell's mapped memory is in RAM, for brightness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InRam {
    /// Every mapped page has RAM of its own.
    All,
    /// Some pages have RAM: at least one does, and at least one does not or
    /// was not scanned yet.
    Some,
    /// No page has RAM of its own: never touched, released, swapped out, or
    /// mapped to the shared zero page.
    None,
    /// No page is known to be in RAM, and some were not scanned yet.
    Unscanned,
}

impl InRam {
    pub const STEPS: [InRam; 3] = [InRam::All, InRam::Some, InRam::None];

    /// The residency of a cell from its page counts. Pages mapped to the
    /// zero page count as not in RAM, since they use none of their own.
    pub fn of(pages: &PageCounts, mapped_pages: u64) -> InRam {
        let resident = pages.resident();
        if resident == 0 {
            if pages.known < mapped_pages { InRam::Unscanned } else { InRam::None }
        } else if resident >= mapped_pages {
            InRam::All
        } else {
            InRam::Some
        }
    }

    /// Share of the color's own OKLCH lightness at this step. Scaling the
    /// red, green and blue values instead, as earlier versions did, also
    /// drains the color out of it: their darkest step turned most colors
    /// into similar dark grays, and the 256-color palette rounded several of
    /// them to the very same gray.
    pub fn lightness(self) -> f64 {
        match self {
            InRam::All => 1.0,
            InRam::Some => 0.80,
            InRam::None | InRam::Unscanned => 0.60,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            InRam::All => "all",
            InRam::Some => "some",
            InRam::None => "none",
            InRam::Unscanned => "not scanned",
        }
    }

    /// The step in a sentence, for the inspector.
    pub fn phrase(self) -> &'static str {
        match self {
            InRam::All => "all in RAM",
            InRam::Some => "partly in RAM",
            InRam::None => "not in RAM",
            InRam::Unscanned => "not scanned yet",
        }
    }

    /// The shade of `rgb` at this step: the same hue, darker. Computing it
    /// costs about a microsecond; the map goes through [`Shades`] instead.
    pub fn apply(self, rgb: (u8, u8, u8)) -> (u8, u8, u8) {
        if self == InRam::All { rgb } else { darken(rgb, self.lightness()) }
    }

    /// Index of the step in [`InRam::STEPS`] (not scanned counts as none).
    fn index(self) -> usize {
        match self {
            InRam::All => 0,
            InRam::Some => 1,
            InRam::None | InRam::Unscanned => 2,
        }
    }
}

/// The three shades of a color: for all, some and no pages in RAM.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ShadeSet {
    pub rgb: [(u8, u8, u8); 3],
    /// What the terminal is sent ([`shade_colors`]).
    pub color: [Color; 3],
}

impl ShadeSet {
    pub fn new(rgb: (u8, u8, u8), truecolor: bool) -> ShadeSet {
        ShadeSet { rgb: InRam::STEPS.map(|s| s.apply(rgb)), color: shade_colors(rgb, truecolor) }
    }

    pub fn rgb(&self, step: InRam) -> (u8, u8, u8) {
        self.rgb[step.index()]
    }

    pub fn color(&self, step: InRam) -> Color {
        self.color[step.index()]
    }
}

/// The shades of colors, computed once per color and frame: the map needs
/// one for every cell (computing one takes about a microsecond), and
/// consecutive cells nearly always share their color.
#[derive(Debug)]
pub struct Shades {
    truecolor: bool,
    last: Option<((u8, u8, u8), ShadeSet)>,
    known: HashMap<(u8, u8, u8), ShadeSet>,
}

impl Shades {
    pub fn new(truecolor: bool) -> Shades {
        Shades { truecolor, last: None, known: HashMap::new() }
    }

    /// The shades of `rgb`.
    pub fn of(&mut self, rgb: (u8, u8, u8)) -> ShadeSet {
        if let Some((key, shades)) = self.last
            && key == rgb
        {
            return shades;
        }
        let truecolor = self.truecolor;
        let shades = *self.known.entry(rgb).or_insert_with(|| ShadeSet::new(rgb, truecolor));
        self.last = Some((rgb, shades));
        shades
    }
}

/// What the pages of a cell mostly are, for the page-state color mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PageState {
    /// Mapped to RAM: private anonymous memory.
    Anon,
    /// File-backed or shared memory in RAM (page cache).
    File,
    /// Part of a huge page.
    Huge,
    /// Mapped to the shared zero page: read but never written.
    Zero,
    Swapped,
    /// Mapped but not backed by anything: never touched, or released.
    Absent,
    /// Not scanned yet.
    Unknown,
}

impl PageState {
    pub fn label(self) -> &'static str {
        match self {
            PageState::Unknown => "not scanned",
            PageState::Absent => "not in RAM",
            PageState::Anon => "anon in RAM",
            PageState::File => "file in RAM",
            PageState::Zero => "zero page",
            PageState::Huge => "huge page",
            PageState::Swapped => "swapped",
        }
    }

    pub fn rgb(self) -> (u8, u8, u8) {
        match self {
            PageState::Unknown => (140, 140, 140),
            PageState::Absent => (70, 70, 88),
            PageState::Anon => (110, 205, 90),
            PageState::File => (80, 180, 215),
            PageState::Zero => (215, 205, 150),
            PageState::Huge => (225, 90, 225),
            PageState::Swapped => (70, 95, 235),
        }
    }

    /// The state covering the most pages of a cell.
    pub fn dominant(c: &PageCounts, mapped_pages: u64) -> PageState {
        let present_other = c.present.saturating_sub(c.zero + c.file + c.huge);
        let candidates = [
            (PageState::Unknown, mapped_pages.saturating_sub(c.known)),
            (PageState::Absent, c.known.min(mapped_pages).saturating_sub(c.present + c.swapped)),
            (PageState::Anon, present_other),
            (PageState::File, c.file),
            (PageState::Zero, c.zero),
            (PageState::Huge, c.huge),
            (PageState::Swapped, c.swapped),
        ];
        candidates.iter().max_by_key(|(_, n)| *n).map_or(PageState::Unknown, |(s, _)| *s)
    }
}

pub fn kind_from_key(key: u64) -> VmaKind {
    VmaKind::ALL.get(key as usize).copied().unwrap_or(VmaKind::Anon)
}

pub fn kind_rgb(kind: VmaKind) -> (u8, u8, u8) {
    match kind {
        VmaKind::Code => (86, 156, 214),
        VmaKind::ReadOnly => (78, 201, 176),
        VmaKind::Data => (220, 210, 110),
        VmaKind::Heap => (235, 130, 60),
        VmaKind::Stack => (200, 120, 230),
        VmaKind::Anon => (115, 195, 95),
        VmaKind::Shared => (235, 95, 150),
        // Not red: red is reserved for the cursor.
        VmaKind::Jit => (235, 235, 235),
        // Never in RAM (no access), so it is mostly seen at the darkest
        // step, which this gray keeps visible.
        VmaKind::Guard => (130, 130, 130),
        VmaKind::Kernel => (170, 150, 115),
        VmaKind::Malloc => (240, 180, 95),
    }
}

pub fn perms_key(p: Perms) -> u64 {
    (p.read as u64) | (p.write as u64) << 1 | (p.exec as u64) << 2 | (p.shared as u64) << 3
}

/// Set in the class key of a mapping from a core file, which tells neither
/// shared from private, and of one whose permissions it does not tell.
const CORE_PERMS: u64 = 1 << 4;
const PERMS_NOT_TOLD: u64 = 1 << 5;

/// The class key of a core file's mapping for [`ColorMode::Perms`]: all whose
/// permissions are not told are one class.
pub fn core_perms_key(p: Perms, known: bool) -> u64 {
    if known { perms_key(p) | CORE_PERMS } else { PERMS_NOT_TOLD }
}

fn perms_of_key(key: u64) -> Perms {
    Perms { read: key & 1 != 0, write: key & 2 != 0, exec: key & 4 != 0, shared: key & 8 != 0 }
}

/// The permissions of a class as `/proc` writes them, "r-xp", without the last
/// letter for a core file's: "r-x".
pub fn perms_letters(key: u64) -> String {
    let letters = perms_of_key(key).to_string();
    match key {
        _ if key & PERMS_NOT_TOLD != 0 => "???".into(),
        _ if key & CORE_PERMS != 0 => letters[..3].into(),
        _ => letters,
    }
}

/// "r-xp read/exec", for the legend.
pub fn perms_label(key: u64) -> String {
    if key & PERMS_NOT_TOLD != 0 {
        return "the core file does not say".into();
    }
    let p = perms_of_key(key);
    let what = match (p.read, p.write, p.exec) {
        (false, false, false) => "no access",
        (true, false, false) => "read",
        (true, true, false) => "read/write",
        (true, false, true) => "read/exec",
        (true, true, true) => "read/write/exec",
        (false, true, false) => "write only",
        (false, false, true) => "exec only",
        (false, true, true) => "write/exec",
    };
    format!("{} {what}{}", perms_letters(key), if p.shared { ", shared" } else { "" })
}

/// Every combination of read, write and execute has its own color; shared
/// mappings are a lighter version of it.
fn perms_rgb(key: u64) -> (u8, u8, u8) {
    if key & PERMS_NOT_TOLD != 0 {
        return ANON_OBJECT_RGB;
    }
    let p = perms_of_key(key);
    let base = match (p.read, p.write, p.exec) {
        (false, false, false) => (130, 130, 130),
        (true, false, false) => (95, 175, 95),
        (true, true, false) => (85, 145, 225),
        (true, false, true) => (240, 145, 45),
        (true, true, true) => (175, 110, 245),
        (false, true, false) => (220, 200, 80),
        (false, false, true) => (80, 200, 200),
        (false, true, true) => (200, 120, 90),
    };
    if p.shared { mix(base, (255, 255, 255), 0.35) } else { base }
}

/// Unnamed anonymous memory in the per-object mode.
const ANON_OBJECT_RGB: (u8, u8, u8) = (150, 150, 150);

/// The first keys' colors, chosen by hand to be told apart at a glance
/// (and in their darker, not-in-RAM versions): sky blue, gold, green,
/// violet, cyan, lime, at least 10 apart in OKLab (×100). No red, pink,
/// magenta or orange: red is the cursor, magenta is bloat, orange is the
/// brk heap.
const FIRST_SLOTS: [(u8, u8, u8); 6] =
    [(86, 180, 233), (240, 200, 60), (110, 205, 110), (175, 140, 255), (10, 235, 230), (170, 230, 70)];

/// The color of slot `slot`. Past the hand-picked ones, OKLCH hues from
/// yellow through green and blue to violet at one lightness, each stepping
/// around by the golden ratio, which puts every new key into the widest gap
/// the earlier ones left. Some of those come close to each other: beyond
/// six keys on screen, the legend is what tells them apart.
pub fn slot_rgb(slot: u32) -> (u8, u8, u8) {
    const FIRST_HUE: f64 = 85.0;
    const HUES: f64 = 215.0;
    if let Some(rgb) = FIRST_SLOTS.get(slot as usize) {
        return *rgb;
    }
    let turn = (slot as f64 * 0.618_033_988_749_895).fract();
    oklch_to_rgb(0.75, 0.14, FIRST_HUE + turn * HUES)
}

/// OKLab of an sRGB color: lightness from 0 to 1 and two axes of color
/// (green to red, blue to yellow), in which distances match how different
/// two colors look.
pub(crate) fn rgb_to_oklab((r, g, b): (u8, u8, u8)) -> [f64; 3] {
    let linear = |c: u8| {
        let c = c as f64 / 255.0;
        if c <= 0.040_45 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
    };
    let (r, g, b) = (linear(r), linear(g), linear(b));
    let l = (0.412_221_470_8 * r + 0.536_332_536_3 * g + 0.051_445_992_9 * b).cbrt();
    let m = (0.211_903_498_2 * r + 0.680_699_545_1 * g + 0.107_396_956_6 * b).cbrt();
    let s = (0.088_302_461_9 * r + 0.281_718_837_6 * g + 0.629_978_700_5 * b).cbrt();
    [
        0.210_454_255_3 * l + 0.793_617_785_0 * m - 0.004_072_046_8 * s,
        1.977_998_495_1 * l - 2.428_592_205_0 * m + 0.450_593_709_9 * s,
        0.025_904_037_1 * l + 0.782_771_766_2 * m - 0.808_675_766_0 * s,
    ]
}

/// `rgb` with its OKLCH lightness scaled by `factor`, keeping its hue and
/// its chroma (the strength of its color), the chroma reduced only as far
/// as sRGB requires at the lower lightness.
pub fn darken(rgb: (u8, u8, u8), factor: f64) -> (u8, u8, u8) {
    let [l, a, b] = rgb_to_oklab(rgb);
    oklch_to_rgb(l * factor, chroma(a, b), b.atan2(a).to_degrees())
}

/// The chroma of an OKLab color: how strong it is, 0 for a gray. Not with
/// `f64::hypot`: its version since glibc 2.35 would keep memlive from starting on
/// systems with an older one. The parts are far too small to overflow.
pub(crate) fn chroma(a: f64, b: f64) -> f64 {
    (a * a + b * b).sqrt()
}

/// sRGB of an OKLCH color (lightness 0–1, chroma, hue in degrees), with
/// the chroma reduced as far as needed to fit in sRGB.
fn oklch_to_rgb(l: f64, c: f64, hue: f64) -> (u8, u8, u8) {
    let linear = |c: f64| {
        let (a, b) = (c * hue.to_radians().cos(), c * hue.to_radians().sin());
        let l_ = (l + 0.396_337_777_4 * a + 0.215_803_757_3 * b).powi(3);
        let m_ = (l - 0.105_561_345_8 * a - 0.063_854_172_8 * b).powi(3);
        let s_ = (l - 0.089_484_177_5 * a - 1.291_485_548_0 * b).powi(3);
        [
            4.076_741_662_1 * l_ - 3.307_711_591_3 * m_ + 0.230_969_929_2 * s_,
            -1.268_438_004_6 * l_ + 2.609_757_401_1 * m_ - 0.341_319_396_5 * s_,
            -0.004_196_086_3 * l_ - 0.703_418_614_7 * m_ + 1.707_614_701_0 * s_,
        ]
    };
    let fits = |rgb: &[f64; 3]| rgb.iter().all(|v| (0.0..=1.0).contains(v));
    let mut rgb = linear(c);
    if !fits(&rgb) {
        let (mut lo, mut hi) = (0.0, c);
        for _ in 0..24 {
            let mid = (lo + hi) / 2.0;
            if fits(&linear(mid)) { lo = mid } else { hi = mid }
        }
        rgb = linear(lo);
    }
    let encode = |v: f64| {
        let v = v.clamp(0.0, 1.0);
        let s = if v <= 0.003_130_8 { 12.92 * v } else { 1.055 * v.powf(1.0 / 2.4) - 0.055 };
        (s * 255.0).round() as u8
    };
    (encode(rgb[0]), encode(rgb[1]), encode(rgb[2]))
}

pub fn mix(a: (u8, u8, u8), b: (u8, u8, u8), t: f64) -> (u8, u8, u8) {
    let f = |x: u8, y: u8| (x as f64 + (y as f64 - x as f64) * t).round() as u8;
    (f(a.0, b.0), f(a.1, b.1), f(a.2, b.2))
}

/// Uses 24-bit color when the terminal supports it, otherwise the entry of
/// the standard 256-color palette that looks closest ([`nearest_indexed`]).
pub fn to_color(rgb: (u8, u8, u8), truecolor: bool) -> Color {
    if truecolor {
        return Color::Rgb(rgb.0, rgb.1, rgb.2);
    }
    thread_local! {
        static INDEXED: std::cell::RefCell<HashMap<(u8, u8, u8), u8>> = Default::default();
    }
    Color::Indexed(INDEXED.with(|known| *known.borrow_mut().entry(rgb).or_insert_with(|| nearest_indexed(rgb))))
}

/// The terminal colors of the shades of `rgb` for all, some and no pages
/// in RAM. Without 24-bit color, three entries of the 256-color palette,
/// each darker than the one before: the palette's few dark colors would
/// otherwise round two shades of some colors to the same entry. Finding
/// them takes about 25 µs per color, so they are kept for the session.
pub fn shade_colors(rgb: (u8, u8, u8), truecolor: bool) -> [Color; 3] {
    let shades = InRam::STEPS.map(|s| s.apply(rgb));
    if truecolor {
        return shades.map(|(r, g, b)| Color::Rgb(r, g, b));
    }
    thread_local! {
        static INDEXED: std::cell::RefCell<HashMap<(u8, u8, u8), [Color; 3]>> = Default::default();
    }
    INDEXED.with(|known| {
        *known.borrow_mut().entry(rgb).or_insert_with(|| {
            let mut below = f64::INFINITY;
            shades.map(|shade| {
                let i = nearest_entry(shade, below).unwrap_or_else(|| nearest_indexed(shade));
                below = indexed_oklab()[i as usize - 16][0] - 0.005;
                Color::Indexed(i)
            })
        })
    })
}

/// The OKLab colors of the 256-color palette's entries 16 to 255: its
/// 6×6×6 color cube and its 24 grays. The first 16 entries are left out:
/// terminals theme them.
fn indexed_oklab() -> &'static [[f64; 3]; 240] {
    static TABLE: std::sync::OnceLock<[[f64; 3]; 240]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let level = |v: u8| if v == 0 { 0 } else { 55 + 40 * v };
        std::array::from_fn(|k| {
            let i = k as u8 + 16;
            let rgb = if i >= 232 {
                let g = 8 + 10 * (i - 232);
                (g, g, g)
            } else {
                let c = i - 16;
                (level(c / 36), level(c / 6 % 6), level(c % 6))
            };
            rgb_to_oklab(rgb)
        })
    })
}

/// The 256-color palette's entry that looks closest to `rgb`
/// ([`nearest_entry`]).
pub fn nearest_indexed(rgb: (u8, u8, u8)) -> u8 {
    nearest_entry(rgb, f64::INFINITY).unwrap_or(16)
}

/// Among the 256-color palette's entries darker than OKLab lightness
/// `below`, the one nearest to `rgb` in OKLab, with a penalty for every
/// degree of hue lost. The cube has few dark colors, and plain distance
/// rounds most dark shades to its one dark gray: the penalty keeps a dark
/// shade of a color the same color, the way the map's shades are meant.
fn nearest_entry(rgb: (u8, u8, u8), below: f64) -> Option<u8> {
    let [l, a, b] = rgb_to_oklab(rgb);
    let strength = chroma(a, b);
    let mut best: Option<(f64, u8)> = None;
    for (k, &[pl, pa, pb]) in indexed_oklab().iter().enumerate() {
        if pl >= below {
            continue;
        }
        let mut d = (l - pl).powi(2) + (a - pa).powi(2) + (b - pb).powi(2);
        if strength > 0.03 {
            // An entry without color loses the hue entirely.
            let turn = if chroma(pa, pb) > 0.02 {
                let diff = (b.atan2(a) - pb.atan2(pa)).abs();
                diff.min(std::f64::consts::TAU - diff)
            } else {
                std::f64::consts::FRAC_PI_2
            };
            d += (strength * turn).powi(2);
        }
        if best.is_none_or(|(top, _)| d < top) {
            best = Some((d, k as u8 + 16));
        }
    }
    best.map(|(_, i)| i)
}

/// Whether the terminal advertises 24-bit color, by the `COLORTERM`
/// convention that most modern terminals follow.
///
/// Under `sudo`, which takes the variable away, it is that of the user's shell
/// (see [`crate::elevated`]): the 256 colors are a poor stand-in, since their
/// palette has few dark colors.
pub fn detect_truecolor() -> bool {
    crate::elevated::variable("COLORTERM").is_some_and(|v| v == "truecolor" || v == "24bit")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_are_colored_by_age_and_size_in_the_heat_colors() {
        let s = 1_000_000_000u64;
        let steps = [0, s, 10 * s, 60 * s + 1].map(|age| HeatAge::since(100 * s - age, 100 * s));
        assert_eq!(steps, [HeatAge::Second, HeatAge::Second, HeatAge::TenSeconds, HeatAge::Older]);
        let sizes = [1, 64, 65, 1024, 1025, 131_072, 131_073].map(SizeClass::of);
        use SizeClass::*;
        assert_eq!(sizes, [Tiny, Tiny, Small, Small, Medium, Medium, Large]);
        assert_eq!(Large.rgb(), HeatAge::Older.rgb(), "from orange for the smallest to blue for the largest");
        assert_eq!(ColorMode::Arena.next(true, false), ColorMode::Age);
        assert_eq!(ColorMode::Age.next(true, false), ColorMode::Size);
        assert_eq!(ColorMode::Size.next(true, false), ColorMode::Kind);
        assert!(ColorMode::Age.is_heap() && ColorMode::Size.is_heap());
    }

    /// Each step ends at a moment of its own: the first moment of the next
    /// step is when a frame is due, and once in the oldest none is.
    #[test]
    fn heat_and_age_know_when_they_step_down() {
        let s = 1_000_000_000u64;
        let t = 10 * s;
        assert_eq!(HeatAge::next_step(t, t, HeatAge::HEAT_RECENT_NS), Some(t + 1_500_000_001));
        assert_eq!(HeatAge::next_step(t, 12 * s, HeatAge::HEAT_RECENT_NS), Some(20 * s + 1));
        assert_eq!(HeatAge::next_step(t, 30 * s, HeatAge::AGE_RECENT_NS), Some(70 * s + 1));
        assert_eq!(HeatAge::next_step(t, 71 * s, HeatAge::AGE_RECENT_NS), None);
        let mut now = t;
        while let Some(at) = HeatAge::next_step(t, now, HeatAge::AGE_RECENT_NS) {
            assert_ne!(HeatAge::since(t, at - 1), HeatAge::since(t, at), "no step at {at}");
            now = at;
        }
        let mut now = t;
        while let Some(at) = HeatAge::next_step(t, now, HeatAge::HEAT_RECENT_NS) {
            assert_ne!(HeatAge::of(Some(t), at - 1), HeatAge::of(Some(t), at), "no step at {at}");
            now = at;
        }
        assert_eq!(HeatAge::of(Some(t), now), HeatAge::Older);
    }

    #[test]
    fn write_heat_steps_from_hot_to_cold() {
        let s = 1_000_000_000u64;
        let now = 100 * s;
        assert_eq!(HeatAge::of(Some(now - s / 2), now), HeatAge::Second);
        assert_eq!(HeatAge::of(Some(now - 5 * s), now), HeatAge::TenSeconds);
        assert_eq!(HeatAge::of(Some(now - 30 * s), now), HeatAge::Minute);
        assert_eq!(HeatAge::of(Some(now - 90 * s), now), HeatAge::Older);
        assert_eq!(HeatAge::of(None, now), HeatAge::Older);
        assert_eq!(ColorMode::Pages.next(false, false), ColorMode::Writes);
        assert_eq!(ColorMode::Writes.next(false, false), ColorMode::Accesses);
        assert_eq!(ColorMode::Accesses.next(true, false), ColorMode::Sharing);
        assert_eq!(ColorMode::Sharing.next(true, false), ColorMode::Site);
        assert_eq!(ColorMode::Sharing.next(false, false), ColorMode::Kind);
        // Mappings whose makers are known, without traced allocations: the
        // site mode, and none of the other heap modes.
        assert_eq!(ColorMode::Sharing.next(false, true), ColorMode::Site);
        assert_eq!(ColorMode::Site.next(false, true), ColorMode::Kind);
    }

    /// `C` goes back through the modes `c` goes through, so that each
    /// undoes the other, whichever modes this session has.
    #[test]
    fn capital_c_goes_back_through_the_modes_c_goes_through() {
        let all = Known { heap: true, calls: true, writes: true, accesses: true };
        let nothing = Known { heap: false, calls: false, writes: false, accesses: false };
        let heap = Known { calls: false, ..all };
        for known in
            [all, nothing, heap, Known { calls: true, writes: true, ..nothing }, Known { writes: false, ..heap }]
        {
            let cycle = ColorMode::cycle(known);
            for (i, &mode) in cycle.iter().enumerate() {
                let next = cycle[(i + 1) % cycle.len()];
                assert_eq!(mode.step(known, true), next, "{mode:?} with {known:?}");
                assert_eq!(next.step(known, false), mode, "{next:?} with {known:?}");
            }
        }
        // From the last mode round to the first, and back.
        assert_eq!(ColorMode::Size.step(heap, true), ColorMode::Kind);
        assert_eq!(ColorMode::Kind.step(heap, false), ColorMode::Size);
        // Without soft-dirty bits, recent writes are left out both ways.
        let no_writes = Known { writes: false, ..heap };
        assert_eq!(ColorMode::Pages.step(no_writes, true), ColorMode::Accesses);
        assert_eq!(ColorMode::Accesses.step(no_writes, false), ColorMode::Pages);
        // So are recent accesses without root.
        let no_accesses = Known { accesses: false, ..heap };
        assert_eq!(ColorMode::Writes.step(no_accesses, true), ColorMode::Sharing);
        assert_eq!(ColorMode::Sharing.step(no_accesses, false), ColorMode::Writes);
        // The diff, which only `d` shows, stands between the last mode and
        // the first; a heap mode at a moment before allocations were
        // traced, between the last of the others and the first.
        assert_eq!(ColorMode::Diff.step(heap, true), ColorMode::Kind);
        assert_eq!(ColorMode::Diff.step(heap, false), ColorMode::Size);
        let no_heap = Known { heap: false, ..heap };
        assert_eq!(ColorMode::Thread.step(no_heap, true), ColorMode::Kind);
        assert_eq!(ColorMode::Thread.step(no_heap, false), ColorMode::Sharing);
    }

    #[test]
    fn residency_comes_in_three_steps() {
        let full = PageCounts { known: 4, present: 4, ..Default::default() };
        let half = PageCounts { known: 4, present: 2, ..Default::default() };
        let none = PageCounts { known: 4, ..Default::default() };
        let zero = PageCounts { known: 4, present: 4, zero: 4, ..Default::default() };
        let swapped = PageCounts { known: 4, swapped: 4, ..Default::default() };
        assert_eq!(InRam::of(&full, 4), InRam::All);
        assert_eq!(InRam::of(&half, 4), InRam::Some);
        assert_eq!(InRam::of(&none, 4), InRam::None);
        assert_eq!(InRam::of(&zero, 4), InRam::None, "the zero page uses no RAM");
        assert_eq!(InRam::of(&swapped, 4), InRam::None, "swapped out is not in RAM");
        assert_eq!(InRam::of(&PageCounts::default(), 4), InRam::Unscanned);
        let partly_scanned = PageCounts { known: 2, present: 2, ..Default::default() };
        assert_eq!(InRam::of(&partly_scanned, 4), InRam::Some, "in RAM as far as scanned");
        let base = (200, 100, 50);
        assert_eq!(InRam::All.apply(base), base);
        let mut shades = Shades::new(true);
        let set = shades.of(base);
        assert_eq!(set.rgb, [base, InRam::Some.apply(base), InRam::None.apply(base)]);
        assert_eq!(set.rgb(InRam::Unscanned), InRam::None.apply(base));
        let (r, g, b) = set.rgb(InRam::Some);
        assert_eq!(set.color(InRam::Some), Color::Rgb(r, g, b));
        assert_eq!(shades.of(base), set, "cached");
    }

    /// Every color of the fixed palettes and the first keys, the way the
    /// map draws it.
    fn drawn_colors() -> Vec<(u8, u8, u8)> {
        let mut colors: Vec<_> = VmaKind::ALL.iter().map(|k| kind_rgb(*k)).collect();
        colors.extend((0..16).map(perms_rgb));
        colors.extend((0..12).map(slot_rgb));
        colors.extend([Hue::Bloat, Hue::Grew, Hue::Shrank, Hue::Same].iter().map(Hue::rgb));
        colors
    }

    #[test]
    fn shades_are_darker_versions_of_the_same_color() {
        for rgb in drawn_colors() {
            let [l, a, b] = rgb_to_oklab(rgb);
            let mut last_l = l;
            for step in [InRam::Some, InRam::None] {
                let [sl, sa, sb] = rgb_to_oklab(step.apply(rgb));
                assert!((sl - l * step.lightness()).abs() < 0.01, "{rgb:?} {step:?}: lightness {sl} of {l}");
                assert!(sl < last_l, "{rgb:?}: each step is darker");
                last_l = sl;
                if chroma(a, b) > 0.05 {
                    let turn = (b.atan2(a) - sb.atan2(sa)).abs().to_degrees();
                    assert!(turn.min(360.0 - turn) < 6.0, "{rgb:?} {step:?} changed hue by {turn}°");
                    // Saturation lost only where sRGB has no room for it.
                    assert!(chroma(sa, sb) > chroma(a, b) * 0.5, "{rgb:?} {step:?} turned gray");
                }
            }
        }
    }

    #[test]
    fn the_256_color_fallback_keeps_shades_colored_and_apart() {
        let gray = |i: u8| {
            let c = i.wrapping_sub(16);
            i >= 232 || (c / 36 == c / 6 % 6 && c / 6 % 6 == c % 6)
        };
        assert_eq!(to_color((0, 0, 0), false), Color::Indexed(16));
        assert_eq!(to_color((255, 255, 255), false), Color::Indexed(231));
        assert_eq!(to_color((255, 0, 0), false), Color::Indexed(196));
        for rgb in drawn_colors() {
            let steps = shade_colors(rgb, false).map(|c| match c {
                Color::Indexed(i) => i,
                other => panic!("{other:?}"),
            });
            assert_eq!(steps[0], nearest_indexed(rgb), "the color itself is the nearest entry");
            let [_, a, b] = rgb_to_oklab(rgb);
            if chroma(a, b) > 0.05 {
                assert!(!steps.iter().any(|i| gray(*i)), "{rgb:?}: a shade became gray: {steps:?}");
            }
            assert!(steps[0] != steps[1] && steps[1] != steps[2], "{rgb:?}: shades merged: {steps:?}");
        }
    }

    #[test]
    fn dominant_page_state() {
        let c = PageCounts { known: 10, present: 6, zero: 4, ..Default::default() };
        assert_eq!(PageState::dominant(&c, 10), PageState::Zero);
        assert_eq!(PageState::dominant(&PageCounts::default(), 10), PageState::Unknown);
        let thp = PageCounts { known: 512, present: 512, huge: 512, ..Default::default() };
        assert_eq!(PageState::dominant(&thp, 512), PageState::Huge);
    }

    #[test]
    fn kind_keys_round_trip() {
        for k in VmaKind::ALL {
            assert_eq!(kind_from_key(k as u64), k);
        }
    }

    #[test]
    fn oklch_matches_known_colors() {
        assert_eq!(oklch_to_rgb(1.0, 0.0, 0.0), (255, 255, 255));
        assert_eq!(oklch_to_rgb(0.0, 0.0, 0.0), (0, 0, 0));
        // Pure sRGB red is about L 0.628, C 0.258, h 29.2.
        let (r, g, b) = oklch_to_rgb(0.628, 0.2577, 29.23);
        assert!(r >= 250 && g <= 5 && b <= 5, "{r} {g} {b}");
    }

    #[test]
    fn keys_keep_their_slots_and_the_first_ones_differ_most() {
        let mut k = KeyedHues::default();
        assert_eq!((k.slot(Family::Site, 77), k.slot(Family::Site, 5)), (0, 1));
        assert_eq!(k.slot(Family::Thread, 5), 0, "each family has its own slots");
        assert_eq!(k.slot(Family::Site, 77), 0, "a key keeps its slot");
        // The hand-picked colors are far apart.
        let dist = |a: (u8, u8, u8), b: (u8, u8, u8)| {
            let d = |x: u8, y: u8| (x as f64 - y as f64).powi(2);
            (d(a.0, b.0) + d(a.1, b.1) + d(a.2, b.2)).sqrt()
        };
        for i in 0..FIRST_SLOTS.len() as u32 {
            for j in 0..i {
                assert!(dist(slot_rgb(i), slot_rgb(j)) > 60.0, "slots {i} and {j} look alike");
            }
        }
    }

    #[test]
    fn keyed_colors_avoid_the_cursor_and_bloat() {
        let hue_of = |(r, g, b): (u8, u8, u8)| {
            let (r, g, b) = (r as f64, g as f64, b as f64);
            let max = r.max(g).max(b);
            let min = r.min(g).min(b);
            let d = max - min;
            let h = if max == r {
                60.0 * (((g - b) / d) % 6.0)
            } else if max == g {
                60.0 * ((b - r) / d + 2.0)
            } else {
                60.0 * ((r - g) / d + 4.0)
            };
            (h + 360.0) % 360.0
        };
        for slot in 0..2000u32 {
            let h = hue_of(slot_rgb(slot));
            assert!((40.0..=265.0).contains(&h), "slot {slot} got hue {h}");
        }
    }

    #[test]
    fn every_permission_combination_has_its_own_color() {
        let colors: std::collections::HashSet<_> = (0..16).map(perms_rgb).collect();
        assert_eq!(colors.len(), 16);
        assert_eq!(perms_label(perms_key(Perms::parse("r-xp").unwrap())), "r-xp read/exec");
        assert_eq!(perms_label(perms_key(Perms::parse("rw-s").unwrap())), "rw-s read/write, shared");
    }
}
