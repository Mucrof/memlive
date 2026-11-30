//! Colors for the grid.

use std::hash::{Hash, Hasher};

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
}

impl ColorMode {
    pub fn next(self) -> ColorMode {
        match self {
            ColorMode::Kind => ColorMode::Perms,
            ColorMode::Perms => ColorMode::Object,
            ColorMode::Object => ColorMode::Kind,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ColorMode::Kind => "kind",
            ColorMode::Perms => "permissions",
            ColorMode::Object => "backing object",
        }
    }

    /// The class key that `mv_core::cells::summarize_row` aggregates by.
    pub fn class_of(self, vma: &Vma) -> u64 {
        match self {
            ColorMode::Kind => vma.kind as u64,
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
            ColorMode::Perms => perms_rgb(class),
            ColorMode::Object => object_rgb(class),
        };
        to_color(rgb, truecolor)
    }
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
        VmaKind::Jit => (255, 70, 70),
        VmaKind::Guard => (105, 105, 105),
        VmaKind::Kernel => (170, 150, 115),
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
        (true, false, true) => (225, 95, 85),
        (_, true, true) => (235, 70, 215),
        _ => (220, 200, 80),
    };
    if shared { mix(base, (255, 255, 255), 0.35) } else { base }
}

/// Spreads hashes around the color wheel at constant saturation and
/// lightness, so that no object color is much darker or brighter than another.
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
    fn kind_keys_round_trip() {
        for k in VmaKind::ALL {
            assert_eq!(kind_from_key(k as u64), k);
        }
    }
}
