//! Colors of the map and what they mean.
//!
//! A cell shows three things at once, each through its own channel, so that
//! none of them can be mistaken for another:
//!
//! - **Hue**: what the memory is, as the color mode (`c`) sees it. Every
//!   color drawn stands for one [`Hue`], and the legend lists the hues on
//!   screen with their meaning.
//! - **Brightness**: how much of the cell is in RAM ([`InRam`]), in three
//!   steps: all of it, some of it, none of it. The darkest step keeps the
//!   hue recognizable, so a dark cell still says what it is. The page-state
//!   mode shows residency as hues instead, and the grays of the heap modes
//!   (memory without a live block) do not change.
//! - **Glyph**: how much of the cell is mapped, or in the allocator's memory
//!   while allocations are traced, how much of it is in live blocks.
//!
//! Red is the cursor's alone, and magenta stands for bloat: the colors that
//! are spread over many keys (files, sites, threads, arenas) avoid both.
//! Those are handed out in the order the keys are first drawn
//! ([`KeyedHues`]), as far apart as the remaining hues allow, at one
//! lightness in OKLCH, a color space where equal lightness looks equally
//! bright: a darker cell then reads as "less in RAM", never as another key.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use mv_core::arena::ArenaId;
use mv_core::pages::PageCounts;
use mv_core::{Perms, Vma, VmaKind};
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
    /// Heap blocks by allocation site (the code that asked for them); other
    /// memory is gray. Needs allocation tracing.
    Site,
    /// Heap blocks by the thread that allocated them.
    Thread,
    /// Heap blocks by allocator arena: the brk heap, each of glibc's
    /// per-thread arenas, and blocks mapped on their own.
    Arena,
    /// Heap memory compared with a baseline taken with `d`.
    Diff,
}

impl ColorMode {
    /// The next mode with `c`. The heap modes come only while allocations
    /// are traced; the diff mode only through `d`.
    pub fn next(self, heap: bool) -> ColorMode {
        match self {
            ColorMode::Kind => ColorMode::Perms,
            ColorMode::Perms => ColorMode::Object,
            ColorMode::Object => ColorMode::Pages,
            ColorMode::Pages if heap => ColorMode::Site,
            ColorMode::Site => ColorMode::Thread,
            ColorMode::Thread => ColorMode::Arena,
            _ => ColorMode::Kind,
        }
    }

    /// Whether the mode colors heap blocks rather than mappings.
    pub fn is_heap(self) -> bool {
        matches!(self, ColorMode::Site | ColorMode::Thread | ColorMode::Arena | ColorMode::Diff)
    }

    pub fn label(self) -> &'static str {
        match self {
            ColorMode::Kind => "kind",
            ColorMode::Perms => "permissions",
            ColorMode::Object => "backing object",
            ColorMode::Pages => "page state",
            ColorMode::Site => "allocation site",
            ColorMode::Thread => "allocating thread",
            ColorMode::Arena => "arena",
            ColorMode::Diff => "diff against baseline",
        }
    }

    /// The class key that `mv_core::cells::summarize_row` aggregates by.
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
    /// Heap modes: memory the allocator has free but that is still in RAM,
    /// the reason RSS does not drop after free.
    Bloat,
    /// Heap modes: allocator memory from before tracing started, about
    /// which nothing is known yet. Drawn hatched.
    UnknownHeap,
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
            Hue::NoBlock => (48, 48, 54),
            Hue::SoloOther => (105, 105, 105),
            Hue::Grew => (80, 220, 90),
            Hue::Shrank => (240, 140, 40),
            Hue::Same => (90, 125, 200),
        }
    }

    /// Whether brightness shows residency for this hue. The page states are
    /// residency already, and the grays mean "nothing to color here".
    pub fn shows_residency(&self) -> bool {
        !matches!(self, Hue::Page(_) | Hue::NoBlock | Hue::SoloOther | Hue::UnknownHeap)
    }

    /// Whether the hue is one of many generated colors (a file, a site, a
    /// thread, an arena), listed by how much of the screen it covers rather
    /// than in a fixed order.
    pub fn is_keyed(&self) -> bool {
        matches!(self, Hue::Object { .. } | Hue::Site { .. } | Hue::Thread { .. } | Hue::Arena { .. })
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
#[derive(Debug, Default)]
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

    /// Share of full brightness. The darkest step is chosen so that hues
    /// stay recognizable: at a quarter, as earlier versions drew memory not
    /// in RAM, most of them ended up as the same near-black.
    pub fn brightness(self) -> f64 {
        match self {
            InRam::All => 1.0,
            InRam::Some => 0.66,
            InRam::None | InRam::Unscanned => 0.40,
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

    /// `rgb` at this step's brightness.
    pub fn apply(self, rgb: (u8, u8, u8)) -> (u8, u8, u8) {
        mix(rgb, (0, 0, 0), 1.0 - self.brightness())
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

fn perms_of_key(key: u64) -> Perms {
    Perms { read: key & 1 != 0, write: key & 2 != 0, exec: key & 4 != 0, shared: key & 8 != 0 }
}

/// "r-xp read/exec", for the legend.
pub fn perms_label(key: u64) -> String {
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
    format!("{p} {what}{}", if p.shared { ", shared" } else { "" })
}

/// Every combination of read, write and execute has its own color; shared
/// mappings are a lighter version of it.
fn perms_rgb(key: u64) -> (u8, u8, u8) {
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

/// Uses 24-bit color when the terminal supports it, otherwise the nearest
/// entry of the standard 256-color palette's 6×6×6 cube.
pub fn to_color((r, g, b): (u8, u8, u8), truecolor: bool) -> Color {
    if truecolor {
        return Color::Rgb(r, g, b);
    }
    let level = |v: u8| -> u8 {
        // Cube levels are 0, 95, 135, 175, 215, 255.
        if v < 48 {
            0
        } else if v < 115 {
            1
        } else {
            ((v as u16 - 35) / 40) as u8
        }
    };
    Color::Indexed(16 + 36 * level(r) + 6 * level(g) + level(b))
}

/// Whether the terminal advertises 24-bit color, by the `COLORTERM`
/// convention that most modern terminals follow.
///
/// `sudo`, `doas` and `pkexec` start mviewer with a fresh environment that
/// lacks `COLORTERM`, although the terminal is still the user's, and the
/// 256 colors are then a poor stand-in: their palette has few dark colors.
/// Under them, the variable is taken from the nearest parent process that
/// has it, which is the user's own `sudo` command or shell.
pub fn detect_truecolor() -> bool {
    let says_so = |v: &str| matches!(v, "truecolor" | "24bit");
    if let Ok(v) = std::env::var("COLORTERM") {
        return says_so(&v);
    }
    let elevated = ["SUDO_UID", "DOAS_USER", "PKEXEC_UID"].iter().any(|k| std::env::var_os(k).is_some());
    elevated && inherited_colorterm().is_some_and(|v| says_so(&v))
}

/// `COLORTERM` of the nearest parent process that has it.
fn inherited_colorterm() -> Option<String> {
    let mut pid = std::process::id();
    for _ in 0..8 {
        pid = parent_of(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)?;
        if pid <= 1 {
            return None;
        }
        // Readable for processes of the same user, and for root.
        let Ok(env) = std::fs::read(format!("/proc/{pid}/environ")) else { continue };
        if let Some(v) = env.split(|&b| b == 0).find_map(|var| var.strip_prefix(b"COLORTERM=")) {
            return Some(String::from_utf8_lossy(v).into_owned());
        }
    }
    None
}

/// The parent's process ID from the contents of `/proc/PID/stat`. The
/// command name comes in parentheses and may itself contain spaces and
/// parentheses, so the fields are counted from the last `)`: the state,
/// then the parent's ID.
fn parent_of(stat: &str) -> Option<u32> {
    stat[stat.rfind(')')? + 1..].split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexed_fallback_hits_cube_corners() {
        assert_eq!(to_color((0, 0, 0), false), Color::Indexed(16));
        assert_eq!(to_color((255, 255, 255), false), Color::Indexed(231));
        assert_eq!(to_color((255, 0, 0), false), Color::Indexed(196));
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
        assert_eq!(InRam::None.apply(base), (80, 40, 20));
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

    #[test]
    fn parent_process_from_stat() {
        assert_eq!(parent_of("4242 (bash) S 4100 4242 4100 34816"), Some(4100));
        assert_eq!(parent_of("77 (we (ird) name) R 1 77 77 0"), Some(1));
        assert_eq!(parent_of("garbage"), None);
        assert!(parent_of(&std::fs::read_to_string("/proc/self/stat").unwrap()).is_some());
    }
}
