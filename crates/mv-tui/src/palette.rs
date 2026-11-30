//! Colors for the grid.

use std::hash::{Hash, Hasher};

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
    /// Heap memory by allocation site (the code that asked for it); the
    /// rest of the address space is dimmed. Needs allocation tracing.
    Site,
    /// Heap memory by the thread that allocated it.
    Thread,
    /// Heap memory by allocator arena: the brk heap and each of glibc's
    /// per-thread arenas.
    Arena,
    /// Heap memory compared with a baseline taken with `d`: green grew, red
    /// shrank, blue unchanged.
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
    /// The page-state mode colors by page counts instead and ignores it.
    pub fn class_of(self, vma: &Vma) -> u64 {
        match self {
            ColorMode::Pages => 0,
            ColorMode::Kind | ColorMode::Site | ColorMode::Thread | ColorMode::Arena | ColorMode::Diff => {
                vma.kind as u64
            }
            ColorMode::Perms => perms_key(vma.perms),
            // 0 is reserved for unnamed anonymous memory; every named object
            // gets an odd hash, so it can never collide with that.
            ColorMode::Object => match vma.name.as_deref() {
                None => 0,
                Some(name) => {
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    name.hash(&mut h);
                    h.finish() | 1
                }
            },
        }
    }

    pub fn color(self, class: u64, truecolor: bool) -> Color {
        let rgb = match self {
            ColorMode::Kind => kind_rgb(kind_from_key(class)),
            ColorMode::Site | ColorMode::Thread | ColorMode::Arena | ColorMode::Diff => {
                background_rgb(kind_from_key(class))
            }
            ColorMode::Perms => perms_rgb(class),
            ColorMode::Object => object_rgb(class),
            ColorMode::Pages => PageState::ALL.get(class as usize).copied().unwrap_or(PageState::Unknown).rgb(),
        };
        to_color(rgb, truecolor)
    }

    /// Base color of a cell before residency shading.
    pub fn cell_rgb(self, class: u64, pages: &PageCounts, mapped_pages: u64) -> (u8, u8, u8) {
        match self {
            ColorMode::Kind => kind_rgb(kind_from_key(class)),
            ColorMode::Perms => perms_rgb(class),
            ColorMode::Object => object_rgb(class),
            ColorMode::Pages => PageState::dominant(pages, mapped_pages).rgb(),
            ColorMode::Site | ColorMode::Thread | ColorMode::Arena | ColorMode::Diff => {
                background_rgb(kind_from_key(class))
            }
        }
    }
}

/// What the pages of a cell mostly are, for the page-state color mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageState {
    /// Not scanned yet.
    Unknown,
    /// Mapped but not backed by anything: never touched, or released.
    Absent,
    /// Private anonymous memory in RAM.
    Anon,
    /// File-backed or shared memory in RAM (page cache).
    File,
    /// Mapped to the shared zero page: read but never written.
    Zero,
    /// Part of a huge page.
    Huge,
    Swapped,
}

impl PageState {
    pub const ALL: [PageState; 7] = [
        PageState::Unknown,
        PageState::Absent,
        PageState::Anon,
        PageState::File,
        PageState::Zero,
        PageState::Huge,
        PageState::Swapped,
    ];

    pub fn label(self) -> &'static str {
        match self {
            PageState::Unknown => "not scanned",
            PageState::Absent => "not resident",
            PageState::Anon => "anon in RAM",
            PageState::File => "file in RAM",
            PageState::Zero => "zero page",
            PageState::Huge => "huge page",
            PageState::Swapped => "swapped",
        }
    }

    pub fn rgb(self) -> (u8, u8, u8) {
        match self {
            PageState::Unknown => (55, 55, 55),
            PageState::Absent => (85, 85, 95),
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

/// Color of swapped-out memory in the residency shading.
pub const SWAP_TINT: (u8, u8, u8) = (70, 95, 235);

/// Applies residency shading: full brightness when every mapped page of the
/// cell uses RAM, darker the fewer do, tinted blue for swapped pages. Pages
/// mapped to the zero page count as not resident, since they use no RAM of
/// their own. Cells that were not scanned yet are drawn half-dark, between the
/// two extremes.
pub fn shade(base: (u8, u8, u8), pages: &PageCounts, mapped_pages: u64) -> (u8, u8, u8) {
    if mapped_pages == 0 {
        return base;
    }
    if pages.known == 0 {
        return mix(base, (0, 0, 0), 0.45);
    }
    let resident = pages.resident() as f64 / mapped_pages as f64;
    let swapped = pages.swapped as f64 / mapped_pages as f64;
    let shaded = mix(base, (0, 0, 0), 0.75 * (1.0 - resident - swapped).clamp(0.0, 1.0));
    if swapped > 0.0 { mix(shaded, SWAP_TINT, 0.7 * swapped.min(1.0)) } else { shaded }
}

fn kind_from_key(key: u64) -> VmaKind {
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
        VmaKind::Guard => (105, 105, 105),
        VmaKind::Kernel => (170, 150, 115),
        VmaKind::Malloc => (240, 180, 95),
    }
}

pub fn perms_key(p: Perms) -> u64 {
    (p.read as u64) | (p.write as u64) << 1 | (p.exec as u64) << 2 | (p.shared as u64) << 3
}

/// The permission classes worth a legend entry, as `(key, label)`.
pub fn perms_legend() -> Vec<(u64, &'static str)> {
    let p = |s: &str| perms_key(Perms::parse(s).unwrap());
    vec![
        (p("r--p"), "r-- read"),
        (p("rw-p"), "rw- read/write"),
        (p("r-xp"), "r-x execute"),
        (p("rwxp"), "rwx all"),
        (p("---p"), "--- none"),
        (p("rw-s"), "rw-s shared"),
    ]
}

fn perms_rgb(key: u64) -> (u8, u8, u8) {
    let (r, w, x, shared) = (key & 1 != 0, key & 2 != 0, key & 4 != 0, key & 8 != 0);
    let base = match (r, w, x) {
        (false, false, false) => (105, 105, 105),
        (true, false, false) => (95, 175, 95),
        (true, true, false) => (85, 145, 225),
        (true, false, true) => (240, 145, 45),
        (_, true, true) => (235, 70, 215),
        _ => (220, 200, 80),
    };
    if shared { mix(base, (255, 255, 255), 0.35) } else { base }
}

/// Spreads hashes around the color wheel at constant saturation and
/// lightness, so that no object color is much darker or brighter than another.
/// In the heap modes, everything that is not a heap block keeps the hue of
/// its kind but recedes, so that the blocks stand out.
fn background_rgb(kind: VmaKind) -> (u8, u8, u8) {
    mix(kind_rgb(kind), (40, 40, 40), 0.75)
}

/// Memory the allocator has free but that is still in RAM: why RSS does not
/// drop after free.
pub const BLOAT_RGB: (u8, u8, u8) = (225, 70, 225);
/// Heap of unknown content: there before allocation tracing started.
pub const UNKNOWN_RGB: (u8, u8, u8) = (110, 110, 110);
/// The diff mode's colors.
pub const GREW_RGB: (u8, u8, u8) = (80, 220, 90);
pub const SHRANK_RGB: (u8, u8, u8) = (230, 70, 60);
pub const SAME_RGB: (u8, u8, u8) = (90, 120, 190);
/// Cells that solo mode leaves out.
pub const SOLO_OTHER_RGB: (u8, u8, u8) = (55, 55, 55);

/// A distinct, evenly bright color for any key (a site, a thread, an arena).
/// Consecutive keys (thread ids) get hues far apart.
pub fn keyed_rgb(key: u64) -> (u8, u8, u8) {
    let spread = key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 40;
    hsl_to_rgb((spread % 360) as f64, 0.70, 0.60)
}

fn object_rgb(hash: u64) -> (u8, u8, u8) {
    if hash == 0 {
        return (120, 140, 120); // unnamed anonymous memory
    }
    let hue = (hash % 360) as f64;
    hsl_to_rgb(hue, 0.60, 0.58)
}

fn hsl_to_rgb(h: f64, s: f64, l: f64) -> (u8, u8, u8) {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let hp = h / 60.0;
    let x = c * (1.0 - (hp % 2.0 - 1.0).abs());
    let (r, g, b) = match hp as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = l - c / 2.0;
    let to = |v: f64| ((v + m) * 255.0).round().clamp(0.0, 255.0) as u8;
    (to(r), to(g), to(b))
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
pub fn detect_truecolor() -> bool {
    matches!(std::env::var("COLORTERM").as_deref(), Ok("truecolor") | Ok("24bit"))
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
    fn shading_dims_untouched_memory() {
        let base = (200, 100, 50);
        let full = PageCounts { known: 4, present: 4, ..Default::default() };
        let none = PageCounts { known: 4, ..Default::default() };
        assert_eq!(shade(base, &full, 4), base);
        assert_eq!(shade(base, &none, 4), mix(base, (0, 0, 0), 0.75));
        let zero = PageCounts { known: 4, present: 4, zero: 4, ..Default::default() };
        assert_eq!(shade(base, &zero, 4), shade(base, &none, 4), "the zero page uses no RAM");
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
}
