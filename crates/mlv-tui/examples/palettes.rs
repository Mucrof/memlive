//! Prints palettes of the map as swatches, each in its three shades (all,
//! some and no pages in RAM), in 24-bit color and in the 256-color palette
//! side by side, for reviewing colors in a real terminal. Today it shows
//! the proposals for coloring heap blocks by age and by size class next to the
//! colors they would share the map with.
//!
//! `cargo run --release -p mlv-tui --example palettes`

use mlv_tui::palette::{HeatAge, Hue, ShadeSet};
use ratatui::style::Color;

fn ansi(c: Color) -> String {
    match c {
        Color::Rgb(r, g, b) => format!("\x1b[38;2;{r};{g};{b}m"),
        Color::Indexed(i) => format!("\x1b[38;5;{i}m"),
        _ => String::new(),
    }
}

/// One line: the label, then the three shades in 24-bit color, then in
/// 256 colors, each shade as a few cells of map.
fn swatch(label: &str, rgb: (u8, u8, u8)) {
    let cells = |truecolor: bool| -> String {
        ShadeSet::new(rgb, truecolor).color.iter().map(|&c| format!("{}██████\x1b[0m ", ansi(c))).collect()
    };
    println!("  {label:<34} {}   {}", cells(true), cells(false));
}

/// A row of map: the colors in turn, two cells each, all in RAM.
fn row(what: &str, colors: &[(u8, u8, u8)]) {
    let line = |truecolor: bool| -> String {
        colors
            .iter()
            .cycle()
            .take(24)
            .map(|&rgb| format!("{}████\x1b[0m", ansi(ShadeSet::new(rgb, truecolor).color[0])))
            .collect()
    };
    println!("  {:<34} {}", format!("{what}, 24-bit"), line(true));
    println!("  {:<34} {}", format!("{what}, 256 colors"), line(false));
}

fn main() {
    println!();
    println!("  {:<34} {:<21}   256 colors: all some none", "", "24-bit: all some none");
    println!("\n Already on the map");
    let heat = [HeatAge::Second, HeatAge::TenSeconds, HeatAge::Minute, HeatAge::Older];
    for (age, what) in heat.iter().zip(["< 1 s", "< 10 s", "< 1 min", "older"]) {
        swatch(&format!("heat: written {what}"), age.rgb());
    }
    for (hue, what) in [
        (Hue::Bloat, "heap: free but in RAM (bloat)"),
        (Hue::Untraced, "heap: from before tracing"),
        (Hue::UnknownHeap, "heap: unknown yet (hatched)"),
        (Hue::NoBlock, "heap: no live block"),
    ] {
        swatch(what, hue.rgb());
    }
    swatch("the cursor", (255, 30, 30));

    println!("\n Proposal A: age and size class both in the heat colors (no new color)");
    for (age, what) in heat.iter().zip(["allocated < 1 s ago", "allocated < 10 s ago", "< 1 min ago", "longer ago"]) {
        swatch(&format!("age: {what}"), age.rgb());
    }
    for (age, what) in heat.iter().zip(["up to 64 B", "up to 1 KiB", "up to 128 KiB", "larger (mapped alone)"]) {
        swatch(&format!("size: {what}"), age.rgb());
    }
    row("side by side", &heat.map(|h| h.rgb()));

    println!("\n Proposal B: age in the heat colors, size class in colors of its own");
    let sizes = [(85, 200, 190), (95, 160, 235), (150, 135, 240), (205, 140, 215)];
    for (rgb, what) in sizes.iter().zip(["up to 64 B", "up to 1 KiB", "up to 128 KiB", "larger (mapped alone)"]) {
        swatch(&format!("size: {what}"), *rgb);
    }
    row("side by side", &sizes);
    // The largest class next to bloat, which the heap modes show too.
    row("largest, bloat, in turn", &[sizes[3], Hue::Bloat.rgb()]);
    println!();
}
