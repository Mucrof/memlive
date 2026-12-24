//! The text in a block, which often tells what the program had the block for.
//!
//! A program does not say what it keeps in a block, so this goes by the bytes. It
//! takes for text only what can hardly be anything else: the bytes of a pointer, a time
//! or a fraction can all look like characters.
//!
//! memlive cannot tell what the program wrote there from what an earlier block left.

use serde::{Deserialize, Serialize};

use crate::leaks::image::MemoryImage;
use crate::text::is_bidi_control;

/// The blocks whose text is looked for, at most: a list has many screens of them, and
/// the texts of millions would take more memory than the rest of a scan's result.
pub const MOST_TEXTS: usize = 10_000;

/// Characters kept of a text: a wide screen has room for them.
const LONGEST: usize = 200;

/// How far into a block a text may begin: behind the first fields of a struct.
const FIELDS: usize = 64;

/// The fewest bytes of a text, but for one that fills its block: four and a zero can as
/// well be a number, such as a time in seconds.
const SHORTEST: usize = 5;

/// So many bytes are text whatever the characters are, and whatever follows them. With
/// fewer, one in a hundred random numbers would look like text.
const LONG: usize = 12;

/// The text in a block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockText {
    /// How many bytes into the block it begins.
    pub at: u32,
    /// Its first line, without control characters. It ends with `…` if there is more of
    /// it than [`LONGEST`] characters.
    pub text: Box<str>,
}

impl BlockText {
    /// The text that a block with these bytes begins with, or else the first one behind
    /// a few fields: at a multiple of 4, as compilers lay out structs. `is_address` tells
    /// whether a word is an address in the program's memory.
    fn of(block: &[u8], is_address: impl Fn(u64) -> bool) -> Option<BlockText> {
        let mut at = 0;
        while at <= FIELDS && at < block.len() {
            let here = &block[at..];
            let number = number(here, at, &is_address);
            if number > 0 {
                at += number;
                continue;
            }
            let blank = here.iter().take(LONGEST).take_while(|b| b.is_ascii_whitespace()).count();
            let line = characters(&here[blank..]);
            let (end, text) = (blank + line.len(), line.trim_end());
            let next = here.get(end);
            let fills = at == 0 && (next.is_none() || next == Some(&0) && end + 1 == here.len());
            let ends = matches!(next, None | Some(0 | b'\n' | b'\r' | 0x1b));
            let enough = text.len() >= SHORTEST || fills && text.chars().count() > 1;
            let is_text = text.len() >= LONG || ends && enough && is_name(text);
            if is_text && text.contains(|c| !is_invisible(c)) {
                return Some(BlockText { at: at as u32, text: shown(text) });
            }
            at = (at + end.max(1)).next_multiple_of(4);
        }
        None
    }
}

/// The text in each of `blocks`, `[start, end)`, as `image` has it: in the first
/// [`MOST_TEXTS`] of them.
pub(super) fn texts(image: &MemoryImage, blocks: &[(u64, u64)]) -> Vec<Option<BlockText>> {
    let areas = &image.areas;
    let is_mapped = |at| areas.get(areas.partition_point(|a| a.end <= at)).is_some_and(|a| a.start <= at);
    let text = |&(start, end): &(u64, u64)| {
        let bytes = image.bytes_from(start).ok()?;
        let size = usize::try_from(end.saturating_sub(start)).unwrap_or(usize::MAX);
        // In a free block, glibc writes the address of the next one like this
        // (`PROTECT_PTR` in its malloc.c). It stays there until the program writes.
        let is_address = |word| is_mapped(word) || is_mapped(word ^ (start >> 12));
        BlockText::of(&bytes[..size.min(bytes.len())], is_address)
    };
    blocks.iter().take(MOST_TEXTS).map(text).collect()
}

/// The characters that `bytes` begin with, up to a control character other than a tab, or
/// to something that is no character.
fn characters(bytes: &[u8]) -> &str {
    let bytes = &bytes[..bytes.len().min(4 * LONGEST + 4)];
    let end = bytes.iter().position(|b| b.is_ascii_control() && *b != b'\t').unwrap_or(bytes.len());
    let text = bytes[..end].utf8_chunks().next().map_or("", |chunk| chunk.valid());
    &text[..text.find(|c| !is_character(c)).unwrap_or(text.len())]
}

/// Whether `c` stands for something in a text: Unicode has many numbers that are no
/// characters, and some for each program's own use.
fn is_character(c: char) -> bool {
    if c.is_ascii() || c.is_alphanumeric() || is_invisible(c) {
        return true;
    }
    // Behind a letter, as an accent has to be: this writes any other as a number.
    let mut letter = [b'a', 0, 0, 0, 0];
    let len = 1 + c.encode_utf8(&mut letter[1..]).len();
    let is_blank = c.is_whitespace() && !c.is_control();
    is_blank || std::str::from_utf8(&letter[..len]).is_ok_and(|text| text.escape_debug().nth(1) == Some(c))
}

/// Whether `c` has no look of its own, but changes that of others, or marks the start of a file.
fn is_invisible(c: char) -> bool {
    is_bidi_control(c)
        || matches!(c, '\u{ad}' | '\u{200b}'..='\u{200d}' | '\u{2060}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}')
}

/// Whether `text` has only what names, numbers, paths and addresses consist of, in one
/// alphabet, and ends like one. The last byte of many fractions is an `@`.
fn is_name(text: &str) -> bool {
    if text.starts_with(['=', ',']) || text.ends_with(['=', ',', '@', '-']) {
        return false;
    }
    let is_latin = text.contains(|c: char| c.is_ascii_alphabetic());
    text.chars().all(|c| match c {
        ' ' | '_' | '-' | '.' | ',' | '/' | ':' | '@' | '=' => true,
        '\0'..='\u{24f}' | '\u{1e00}'..='\u{1eff}' => c.is_alphanumeric(),
        _ => c.is_alphanumeric() && !is_latin,
    })
}

/// How many bytes, of the block's from `at` on, are an address or fractions whose bytes
/// can look like characters: 0 if they are neither.
fn number(bytes: &[u8], at: usize, is_address: impl Fn(u64) -> bool) -> usize {
    // Tenths and thirds have the same digits over and over in binary: 10.6 is `333333%@`.
    let repeats = |digits: &[u8]| matches!(digits[0], b'3' | b'f' | b'U') && digits.iter().all(|d| *d == digits[0]);
    if at.is_multiple_of(8)
        && let Some(word) = bytes.first_chunk::<8>()
    {
        let is_fraction = repeats(&word[1..5]) && (0x3f..=0x42).contains(&word[7]);
        if is_fraction || is_address(u64::from_le_bytes(*word)) {
            return 8;
        }
    }
    // In four bytes, 40.05 is `33 B`. One alone can as well be the start of a text, such as
    // `33 Baker Street`.
    let is_fraction = |word: &&[u8; 4]| repeats(&word[..2]) && (0x3e..=0x43).contains(&word[3]);
    match bytes.as_chunks::<4>().0.iter().take(FIELDS).take_while(is_fraction).count() {
        1 => 0,
        fractions => 4 * fractions,
    }
}

/// `text` as a list shows it: a tab as a blank, and not more than fits.
fn shown(text: &str) -> Box<str> {
    let mut left = text.chars().filter(|&c| !is_invisible(c));
    let mut shown: String = left.by_ref().take(LONGEST).map(|c| if c.is_whitespace() { ' ' } else { c }).collect();
    if left.next().is_some() {
        shown.push('…');
    }
    shown.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leaks::image::{Area, AreaKind};

    /// Where the program has memory in these tests.
    const HEAP: std::ops::Range<u64> = 0x5555_5550_0000..0x5655_7060_0000;

    fn text_in(block: &[u8]) -> Option<(u32, String)> {
        BlockText::of(block, |word| HEAP.contains(&word)).map(|t| (t.at, t.text.into()))
    }

    fn starts_with(block: &[u8], text: &str) {
        assert_eq!(text_in(block), Some((0, text.into())), "{block:x?}");
    }

    /// `text` behind `fields`, in a block of 80 bytes that were zeros before.
    fn behind(fields: &[u8], text: &str) -> Vec<u8> {
        let mut block = [fields, text.as_bytes()].concat();
        block.resize(80, 0);
        block
    }

    #[test]
    fn a_text_ends_with_its_line() {
        starts_with(b"GET /orders/206 HTTP/1.1\r\nHost: shop\r\n\0", "GET /orders/206 HTTP/1.1");
        starts_with(b"/orders/206\0/customers/12\0", "/orders/206");
        starts_with("Zażółć gęślą jaźń\0".as_bytes(), "Zażółć gęślą jaźń");
        starts_with("名前: 山田\0\0\0".as_bytes(), "名前: 山田");
        starts_with(b"1042\tAna\tZagreb\n1043\t", "1042 Ana Zagreb");
        starts_with(b"\r\n\r\n  <html lang=\"en\">\n", "<html lang=\"en\">");
        starts_with(b"       A title of a page\n", "A title of a page");
        starts_with(b"---> Running in 5 minutes\n", "---> Running in 5 minutes");
        starts_with(b"33 Baker Street\0", "33 Baker Street");
        starts_with(b"5333 N Ash Street\0", "5333 N Ash Street");
        // Without a zero, up to the last byte of the block.
        starts_with(b"/orders/206", "/orders/206");
        starts_with(&[b'x'; 5000], &("x".repeat(LONGEST) + "…"));
        starts_with(&[b'x'; LONGEST], &"x".repeat(LONGEST));
    }

    /// The terminal gets nothing that it would act on.
    #[test]
    fn a_text_has_no_control_characters() {
        starts_with(b"status: \x1b[31mfailed\x1b[0m\0", "status:");
        starts_with(b"building target\x07 done\0", "building target");
        starts_with("\u{feff}<?xml version=\"1.0\"?>\0".as_bytes(), "<?xml version=\"1.0\"?>");
        starts_with("invoice\u{202e}fdp.exe\0".as_bytes(), "invoicefdp.exe");
        starts_with("invoices of May\u{9b}2J\0".as_bytes(), "invoices of May");
        assert_eq!(text_in(b"\x1b]0;a title\x07\0\0\0\0\0\0"), None);
        assert_eq!(text_in("\u{feff}\u{200b}\u{200b}\u{202e}\u{202c}\0".as_bytes()), None);
    }

    #[test]
    fn short_texts_are_names() {
        starts_with(b"Ana 7\0..", "Ana 7");
        starts_with("Łódź\0".as_bytes(), "Łódź");
        starts_with("名前\0\0".as_bytes(), "名前");
        // One that fills its block is no number, however short it is.
        starts_with(b"eth0\0", "eth0");
        starts_with(b"hello", "hello");
        for block in [&b"eth0\0\0\0\0"[..], b"wm$Et\"\0\0", b"id\0\0", b"GET /a \x80\x03", "z0TӪ\0\0\0".as_bytes()] {
            assert_eq!(text_in(block), None, "{block:x?}");
        }
    }

    #[test]
    fn numbers_are_no_text() {
        let words = |words: &[u64]| words.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
        let floats = |floats: &[f32]| floats.iter().flat_map(|f| f.to_le_bytes()).collect::<Vec<u8>>();
        // Addresses, whose bytes are `PBcd!U` and `0a4t_U`.
        assert_eq!(text_in(&words(&[0x5521_6463_4250, 0x555f_7434_6130, 7])), None);
        // The seconds since 1970: `ZZZk`.
        assert_eq!(text_in(&words(&[0x6b5a_5a5a, 0x6b5a_5a5b])), None);
        assert_eq!(text_in(&words(&[10.6f64.to_bits(), 50.4f64.to_bits(), (128.0f64 / 3.0).to_bits()])), None);
        assert_eq!(text_in(&words(&[(1.1f64 * 3.0).to_bits(), (4096.4f64).to_bits()])), None);
        // `3333sž@`, and `LȻ@=` from the middle of one number to the next.
        assert_eq!(text_in(&words(&[7877.45f64.to_bits(), 0, 7112.3f64.to_bits(), 0x0a3d])), None);
        assert_eq!(text_in(&floats(&[0.7, 2.6, 0.9, 3.6])), None);
        assert_eq!(text_in(&[0; 100]), None);
        assert_eq!(text_in(&[]), None);
        let random = |i: u64| (i.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (i << 7)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let seen = (0..10_000).filter(|&i| text_in(&words(&[random(i), i, random(i + 1), i])).is_some()).count();
        assert!(seen < 50, "{seen} of 10,000 blocks with random numbers");
    }

    #[test]
    fn a_text_may_come_behind_fields() {
        let at = |at, text: &str| Some((at, text.to_string()));
        assert_eq!(text_in(&behind(&7u32.to_le_bytes(), "customer-12")), at(4, "customer-12"));
        assert_eq!(text_in(&behind(&0x5555_5550_4130u64.to_le_bytes(), "customer-12")), at(8, "customer-12"));
        assert_eq!(text_in(&behind(&10.6f64.to_le_bytes(), "Ana Kovač")), at(8, "Ana Kovač"));
        let place = [40.05f32, 2.6].map(f32::to_le_bytes);
        assert_eq!(text_in(&behind(&place.concat(), "Zagreb")), at(8, "Zagreb"));
        assert_eq!(text_in(&behind(&[0; 40], "orders")), at(40, "orders"));
        // The first text of several.
        assert_eq!(text_in(&behind(&[0; 16], "from\0\0\0\0Zagreb\0\0Split")), at(24, "Zagreb"));
        assert_eq!(text_in(&behind(&[0; 68], "too far away")), None);
    }

    #[test]
    fn texts_come_from_the_copy() {
        let mut image = MemoryImage::with_room([(0x1000, 0x2000), (0x5000, 0x6000)]);
        let room = image.room();
        room[0x10..0x1c].copy_from_slice(b"GET /orders\0");
        room[0xff8..0x1000].copy_from_slice(b"the last");
        // An address, and one as a free block has it: their bytes are `PBcdef` and `mQcdef`.
        image.areas = vec![Area { start: 0x6665_6463_0000, end: 0x6665_6464_0000, kind: AreaKind::Anonymous }];
        let room = image.room();
        room[0x100..0x108].copy_from_slice(b"PBcdef\0\0");
        room[0x200..0x208].copy_from_slice(&(0x6665_6463_5000u64 ^ 1).to_le_bytes());
        let mut blocks = vec![(0x1010, 0x1013), (0x1010, 0x1020), (0x1ff8, 0x2100), (0x3000, 0x3100), (0x5000, 0x5100)];
        blocks.extend([(0x1100, 0x1120), (0x1200, 0x1220)]);
        let found = texts(&image, &blocks);
        let found: Vec<Option<&str>> = found.iter().map(|t| t.as_ref().map(|t| &*t.text)).collect();
        assert_eq!(found, [Some("GET"), Some("GET /orders"), Some("the last"), None, None, None, None]);
        assert_eq!(texts(&image, &vec![(0x1010, 0x1020); MOST_TEXTS + 1]).len(), MOST_TEXTS);
    }
}
