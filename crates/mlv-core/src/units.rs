//! Formatting and parsing of byte sizes and addresses.

const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];

/// Formats a byte count with a binary unit, e.g. `16 KiB`, `41.2 TiB`.
///
/// Exact multiples of a unit print without decimals so that power-of-two
/// granularities (the common case in this tool) read cleanly.
pub fn format_size(bytes: u64) -> String {
    let mut unit = 0;
    let mut value = bytes as f64;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        return format!("{bytes} B");
    }
    let divisor = 1u64 << (10 * unit);
    if bytes.is_multiple_of(divisor) {
        format!("{} {}", bytes / divisor, UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Compact variant for dense tables and headers, e.g. `412.3M`, `16K`.
pub fn format_size_short(bytes: u64) -> String {
    const SHORT: [&str; 7] = ["B", "K", "M", "G", "T", "P", "E"];
    let mut unit = 0;
    let mut value = bytes as f64;
    while value >= 1024.0 && unit < SHORT.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        return format!("{bytes}B");
    }
    let divisor = 1u64 << (10 * unit);
    if bytes.is_multiple_of(divisor) {
        format!("{}{}", bytes / divisor, SHORT[unit])
    } else {
        format!("{value:.1}{}", SHORT[unit])
    }
}

/// A size that is only roughly known: with two digits, or as many as it has before the
/// point (`7.6 MiB`, `13 MiB`, `976 KiB`).
pub fn about_size(bytes: u64) -> String {
    rounded(format_size(bytes))
}

/// As [`about_size`], for tables: `7.6M`, `13M`.
pub fn about_size_short(bytes: u64) -> String {
    rounded(format_size_short(bytes))
}

/// `size` without its digit after the point, if two or more stand before that.
fn rounded(size: String) -> String {
    let Some(point) = size.find('.').filter(|&at| at > 1) else { return size };
    let unit = size[point..].trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    let number: f64 = size[..size.len() - unit.len()].parse().unwrap_or(0.0);
    format!("{number:.0}{unit}")
}

/// "1 block", "12 blocks": `n` of `what`, in the plural but for one.
pub fn counted(n: u64, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// Parses sizes such as `4096`, `16K`, `16k`, `16KiB`, `2M`, `1G`, `0x1000`.
pub fn parse_size(input: &str) -> Option<u64> {
    let s = input.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    let digits_end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (number, suffix) = s.split_at(digits_end);
    let number: u64 = number.parse().ok()?;
    let shift = match suffix.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 0,
        "k" | "kb" | "kib" => 10,
        "m" | "mb" | "mib" => 20,
        "g" | "gb" | "gib" => 30,
        "t" | "tb" | "tib" => 40,
        _ => return None,
    };
    number.checked_mul(1u64 << shift)
}

/// Parses a hexadecimal address with or without a `0x` prefix.
pub fn parse_addr(input: &str) -> Option<u64> {
    let s = input.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if s.is_empty() || s.len() > 16 {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

/// Number of hex digits needed to print every address up to `max_addr`.
/// User-space addresses on x86-64 fit in 12 digits; the legacy `[vsyscall]`
/// page lives at 0xffffffffff600000 and needs 16.
pub fn addr_width(max_addr: u64) -> usize {
    if max_addr <= 0xffff_ffff_ffff { 12 } else { 16 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_exact_and_fractional_sizes() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(16 * 1024), "16 KiB");
        assert_eq!(format_size(1536), "1.5 KiB");
        assert_eq!(format_size(64 << 20), "64 MiB");
        assert_eq!(format_size_short(16 * 1024), "16K");
        assert_eq!(format_size_short(1536), "1.5K");
        // Roughly: two digits, or as many as stand before the point.
        for (bytes, about, short) in [
            (900, "900 B", "900B"),
            (1536, "1.5 KiB", "1.5K"),
            (13_900_000, "13 MiB", "13M"),
            ((1 << 20) - 1, "1024 KiB", "1024K"),
            (16 << 20, "16 MiB", "16M"),
        ] {
            assert_eq!((about_size(bytes), about_size_short(bytes)), (about.into(), short.into()));
        }
    }

    #[test]
    fn parses_sizes_with_suffixes() {
        assert_eq!(parse_size("4096"), Some(4096));
        assert_eq!(parse_size("16K"), Some(16384));
        assert_eq!(parse_size("16 KiB"), Some(16384));
        assert_eq!(parse_size("2m"), Some(2 << 20));
        assert_eq!(parse_size("1G"), Some(1 << 30));
        assert_eq!(parse_size("0x1000"), Some(4096));
        assert_eq!(parse_size("12Q"), None);
        assert_eq!(parse_size(""), None);
    }

    #[test]
    fn parses_addresses() {
        assert_eq!(parse_addr("7f3a2c04c000"), Some(0x7f3a2c04c000));
        assert_eq!(parse_addr("0x7f3a2c04c000"), Some(0x7f3a2c04c000));
        assert_eq!(parse_addr("xyz"), None);
        assert_eq!(parse_addr("12345678901234567"), None);
    }
}
