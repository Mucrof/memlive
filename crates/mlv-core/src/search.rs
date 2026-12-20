//! Contents to look for in a program's memory: text, bytes or a number, as `/`
//! takes them, and where they are.
//!
//! # What is a hit
//!
//! Text and bytes are found wherever they lie. A number is found as a word of
//! 8 bytes, or of 4 if they can hold it, at an address that is a multiple of
//! the word's size, where compilers put numbers: elsewhere the same bytes are
//! parts of other values. Hits do not overlap: the search goes on after the end
//! of each, and a word of 8 bytes is not found again as one of 4.
//!
//! # In steps
//!
//! Memory is searched from the lowest address up, in steps
//! ([`ContentSearcher::look`]). Each takes a moment and says where the next one
//! goes on. So whoever asks for them can show how far the search is, and ends
//! it by asking for no more; and a step asked for by another process takes no
//! longer than any other.
//!
//! [`step`] is that step for any memory ([`Memory`]): a running program's, or a
//! core file's. What lies across two of the pieces it reads, or across two
//! steps, is found like the rest, and once.

use memchr::memmem;
use serde::{Deserialize, Serialize};

use crate::pages::PAGE_SIZE;

/// The longest text or run of bytes looked for.
pub const MAX_PATTERN: usize = 1024;

/// The most hits a search keeps. A value such as 1 can be everywhere.
pub const MAX_HITS: usize = 100_000;

/// Memory is read in pieces of this size.
const PIECE: usize = 1 << 20;

/// What to look for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pattern {
    /// These bytes, at any address.
    Bytes(Vec<u8>),
    Number(Number),
}

/// A number, as the words of memory that hold it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Number {
    /// The word of 8 bytes: an integer, or a double.
    pub wide: u64,
    /// The word of 4 bytes, an integer or a float, if one can hold the number.
    pub narrow: Option<u32>,
    /// Given with a point or an exponent: a double and a float.
    pub float: bool,
}

/// A place where the contents looked for were found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hit {
    pub at: u64,
    pub len: u32,
}

impl Hit {
    /// The address after it.
    pub fn end(&self) -> u64 {
        self.at.saturating_add(u64::from(self.len))
    }
}

impl Pattern {
    /// What `input` asks to look for, or why that cannot be read: `"text"`,
    /// with or without the closing quote; `x:de ad be ef`; `=42`, `=-1`,
    /// `=0x7f3a2c04c010` or `=2.5`. `None` for anything else, such as a name.
    pub fn parse(input: &str) -> Option<Result<Pattern, String>> {
        let typed = input.trim_start();
        if let Some(text) = typed.strip_prefix('"') {
            // Spaces count in the text, but not after its closing quote.
            let text = text.trim_end().strip_suffix('"').unwrap_or(text);
            return Some(Pattern::of_bytes(text.as_bytes().to_vec()));
        }
        // `x::y` is a name.
        if let Some(hex) = typed.strip_prefix("x:").filter(|rest| !rest.starts_with(':')) {
            return Some(bytes_of_hex(hex).and_then(Pattern::of_bytes));
        }
        typed.strip_prefix('=').map(|value| Number::parse(value.trim()).map(Pattern::Number))
    }

    fn of_bytes(bytes: Vec<u8>) -> Result<Pattern, String> {
        let pattern = Pattern::Bytes(bytes);
        pattern.check().map(|()| pattern)
    }

    /// Why it cannot be looked for: it has no bytes, or too many.
    fn check(&self) -> Result<(), String> {
        match self.longest() {
            0 => Err("there is nothing to search for".into()),
            1..=MAX_PATTERN => Ok(()),
            n => Err(format!("{n} bytes are too many to search for (at most {MAX_PATTERN})")),
        }
    }

    /// The most bytes a hit has.
    pub fn longest(&self) -> usize {
        match self {
            Pattern::Bytes(b) => b.len(),
            Pattern::Number(_) => 8,
        }
    }

    /// What a hit of `len` bytes holds, where the same number can be found as
    /// several things.
    pub fn found_as(&self, len: u32) -> Option<&'static str> {
        let Pattern::Number(n) = self else { return None };
        Some(match (n.float, len) {
            (true, 4) => "a float",
            (true, _) => "a double",
            (false, 4) => "4 bytes",
            (false, _) => "8 bytes",
        })
    }

    /// Where it is in `bytes`, which start at address `at`.
    pub fn find_in(&self, at: u64, bytes: &[u8]) -> Vec<Hit> {
        let mut sweep = Sweep::new(self, at, usize::MAX);
        sweep.end = at + bytes.len() as u64;
        sweep.decide(bytes, true);
        sweep.hits
    }

    /// Which of `bytes`, which start at address `at`, are part of it: ranges
    /// `[start, end)`, in address order. Unlike hits, they do not depend on
    /// where a search began: every one of five `a` is part of `aa`.
    pub fn covers(&self, at: u64, bytes: &[u8]) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut add = |start: u64, end: u64| match out.last_mut() {
            Some(last) if last.1 >= start => last.1 = end,
            _ => out.push((start, end)),
        };
        match self {
            Pattern::Bytes(b) => {
                let finder = memmem::Finder::new(b);
                let mut from = 0;
                while let Some(found) = bytes.get(from..).and_then(|rest| finder.find(rest)) {
                    let start = at + (from + found) as u64;
                    add(start, start + b.len() as u64);
                    from += found + 1;
                }
            }
            Pattern::Number(_) => self.find_in(at, bytes).iter().for_each(|h| add(h.at, h.end())),
        }
        out
    }

    /// Whether `bytes`, read again where a hit was, still hold it.
    pub fn is(&self, bytes: &[u8]) -> bool {
        match self {
            Pattern::Bytes(b) => b == bytes,
            Pattern::Number(n) => {
                bytes == n.wide.to_le_bytes() || n.narrow.is_some_and(|narrow| bytes == narrow.to_le_bytes())
            }
        }
    }
}

/// The bytes `hex` writes: two digits each, with spaces between them or not.
fn bytes_of_hex(hex: &str) -> Result<Vec<u8>, String> {
    let mut digits = Vec::with_capacity(hex.len());
    for c in hex.chars().filter(|c| !c.is_whitespace()) {
        digits.push(c.to_digit(16).ok_or_else(|| {
            format!(
                "{c:?} is not a hex digit. Write bytes like this: x:de ad \
                                                          be ef"
            )
        })?);
    }
    let (pairs, rest) = digits.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(format!(
            "{} hex digits do not make whole bytes. Write two digits for each byte, like this: x:de \
                            ad be ef",
            digits.len()
        ));
    }
    Ok(pairs.iter().map(|[high, low]| (high << 4 | low) as u8).collect())
}

impl Number {
    /// `42`, `-1`, `0x7f3a2c04c010`, or with a point or an exponent, `2.5` and
    /// `1e9`.
    fn parse(value: &str) -> Result<Number, String> {
        let not_one =
            || format!("{value:?} is not a number. Write numbers like this: =42, =-1, =0x7f3a2c04c010 or =2.5");
        let (negative, digits) = match value.strip_prefix('-') {
            Some(digits) => (true, digits),
            None => (false, value.strip_prefix('+').unwrap_or(value)),
        };
        let hex = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X"));
        // Only digits from here on: the parsers below take signs, and names
        // such as `inf`.
        let is_decimal = digits.starts_with(|c: char| c.is_ascii_digit() || c == '.');
        if hex.is_none() && is_decimal && digits.contains(['.', 'e', 'E']) {
            let double: f64 = value.parse().map_err(|_| not_one())?;
            if !double.is_finite() {
                return Err(format!("{value} is too large for a double"));
            }
            // The float nearest to it, unless it is out of a float's range.
            let float = double as f32;
            let held = float.is_finite() && (float != 0.0 || double == 0.0);
            return Ok(Number { wide: double.to_bits(), narrow: held.then(|| float.to_bits()), float: true });
        }
        let (digits, radix) = hex.map_or((digits, 10), |digits| (digits, 16));
        if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
            return Err(not_one());
        }
        let out_of_range = || format!("{value} is too large for 8 bytes");
        let size = u64::from_str_radix(digits, radix).map_err(|_| out_of_range())?;
        if !negative {
            return Ok(Number { wide: size, narrow: u32::try_from(size).ok(), float: false });
        }
        let value = 0i64.checked_sub_unsigned(size).ok_or_else(out_of_range)?;
        Ok(Number { wide: value as u64, narrow: i32::try_from(value).ok().map(|v| v as u32), float: false })
    }

    /// Whether any of `words` may hold it. The processor compares many at once,
    /// which a loop that stops at a hit would keep it from.
    fn may_be_in(&self, words: &[[u8; 8]]) -> bool {
        let words = words.iter().map(|w| u64::from_le_bytes(*w));
        match self.narrow {
            Some(n) => words.fold(false, |any, w| any | (w == self.wide) | (w as u32 == n) | ((w >> 32) as u32 == n)),
            None => words.fold(false, |any, w| any | (w == self.wide)),
        }
    }
}

/// A search through memory that comes in pieces, in address order.
///
/// Where one piece ends and the next begins at the same address, what lies
/// across that border is found, and found once: the bytes at the end of a piece
/// that a hit may still begin in are kept until the next piece comes.
struct Sweep<'a> {
    pattern: &'a Pattern,
    finder: Option<memmem::Finder<'a>>,
    /// The bytes kept, `kept` of them, and room for a piece after them.
    buf: Vec<u8>,
    kept: usize,
    /// Where the memory seen last ends.
    end: u64,
    /// The first address a hit may still begin at.
    next: u64,
    limit: usize,
    /// Bytes of the memory seen that lie before `next`.
    passed: u64,
    hits: Vec<Hit>,
}

impl<'a> Sweep<'a> {
    /// A search for hits that begin at `from` or above, `limit` at most.
    fn new(pattern: &'a Pattern, from: u64, limit: usize) -> Sweep<'a> {
        let finder = match pattern {
            Pattern::Bytes(b) => Some(memmem::Finder::new(b)),
            Pattern::Number(_) => None,
        };
        let limit = limit.max(1);
        Sweep { pattern, finder, buf: Vec::new(), kept: 0, end: from, next: from, limit, passed: 0, hits: Vec::new() }
    }

    /// Whether it has as many hits as it may. It looks at nothing more then.
    fn is_full(&self) -> bool {
        self.hits.len() >= self.limit
    }

    /// Looks in the piece of `len` bytes at `at`, or fewer, that `read` reads
    /// into the space it is given: as many as it returns.
    fn read<E>(&mut self, at: u64, len: usize, read: impl FnOnce(&mut [u8]) -> Result<usize, E>) -> Result<usize, E> {
        if at != self.end {
            self.finish();
            self.end = at;
            self.next = self.next.max(at);
        }
        let mut buf = std::mem::take(&mut self.buf);
        buf.resize(PIECE + self.pattern.longest(), 0);
        let len = len.min(PIECE);
        let n = read(&mut buf[self.kept..self.kept + len]);
        if let Ok(n @ 1..) = n {
            let n = n.min(len);
            let there = self.kept + n;
            self.end = at + n as u64;
            self.decide(&buf[..there], false);
            // What a hit may still begin in goes to the front: nothing, where
            // the piece ends before the address the search starts from.
            self.kept = if self.is_full() { 0 } else { self.end.saturating_sub(self.next) as usize };
            buf.copy_within(there - self.kept..there, 0);
        }
        self.buf = buf;
        n
    }

    /// No more memory follows the last piece without a gap: what a hit may still
    /// begin in is looked at as it is.
    fn finish(&mut self) {
        if self.kept > 0 {
            let buf = std::mem::take(&mut self.buf);
            self.decide(&buf[..self.kept], true);
            self.buf = buf;
            self.kept = 0;
        }
    }

    /// Where a search goes on that stops here, after looking at memory up to
    /// `stop`: before it, where a hit may begin that ends above.
    fn goes_on_at(&mut self, stop: u64) -> u64 {
        if self.end != stop {
            self.finish();
        }
        if self.is_full() || self.end == stop { self.next } else { self.next.max(stop) }
    }

    /// Finds the hits in `bytes`, which end at [`Sweep::end`], and moves
    /// [`Sweep::next`] past every address it knows whether a hit begins at. The
    /// last bytes are left undecided, unless no more follow (`last`).
    fn decide(&mut self, bytes: &[u8], last: bool) {
        if self.is_full() {
            return;
        }
        let base = self.end - bytes.len() as u64;
        self.next = self.next.max(base);
        let before = self.next;
        match self.pattern {
            Pattern::Bytes(b) => self.decide_bytes(b.len(), base, bytes, last),
            Pattern::Number(n) => self.decide_words(*n, base, bytes, last),
        }
        self.passed += self.next - before;
    }

    /// As [`Sweep::decide`], for `len` bytes in `bytes`, which start at `base`.
    fn decide_bytes(&mut self, len: usize, base: u64, bytes: &[u8], last: bool) {
        let Some(finder) = &self.finder else { return };
        let from = (self.next - base) as usize;
        for found in finder.find_iter(bytes.get(from..).unwrap_or_default()) {
            let at = base + (from + found) as u64;
            self.hits.push(Hit { at, len: len as u32 });
            self.next = at + len as u64;
            if self.hits.len() >= self.limit {
                return;
            }
        }
        let undecided = if last { 0 } else { len as u64 - 1 };
        self.next = self.next.max(self.end.saturating_sub(undecided));
    }

    /// As [`Sweep::decide`], for a number in `bytes`, which start at `base`.
    fn decide_words(&mut self, n: Number, base: u64, bytes: &[u8], last: bool) {
        /// Words compared before one of them is looked at.
        const BLOCK: usize = 64;
        let end = self.end;
        let is_narrow = |at: u64| {
            let from = (at - base) as usize;
            let half = bytes.get(from..from + 4).map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")));
            n.narrow.is_some() && half == n.narrow
        };
        let mut at = self.next.next_multiple_of(4);
        // The upper half of a word of 8 bytes whose lower half was looked at.
        if !at.is_multiple_of(8) && at + 4 <= end {
            if is_narrow(at) && !self.add(at, 4) {
                return;
            }
            at += 4;
        }
        if at.is_multiple_of(8) && at < end {
            for block in bytes[(at - base) as usize..].as_chunks::<8>().0.chunks(BLOCK) {
                if n.may_be_in(block) {
                    for (k, w) in block.iter().enumerate() {
                        let at = at + 8 * k as u64;
                        let there_is_room = match u64::from_le_bytes(*w) == n.wide {
                            true => self.add(at, 8),
                            false => (!is_narrow(at) || self.add(at, 4)) && (!is_narrow(at + 4) || self.add(at + 4, 4)),
                        };
                        if !there_is_room {
                            return;
                        }
                    }
                }
                at += 8 * block.len() as u64;
            }
            // Memory that ends in the middle of a word of 8 bytes.
            if last && at + 4 <= end && is_narrow(at) && !self.add(at, 4) {
                return;
            }
        }
        self.next = self.next.max(if last { end } else { at.min(end) });
    }

    /// Keeps a hit; false once there is no room for another.
    fn add(&mut self, at: u64, len: u32) -> bool {
        self.hits.push(Hit { at, len });
        self.next = at + u64::from(len);
        !self.is_full()
    }
}

/// Memory that a search did not look at, in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftOut {
    /// Swapped out: reading it would bring it back into RAM.
    pub swapped: u64,
    /// In RAM, but not readable from outside the program, such as a device's.
    pub unreadable: u64,
    /// Not in the core file searched.
    pub unknown: u64,
}

impl std::ops::AddAssign for LeftOut {
    fn add_assign(&mut self, more: LeftOut) {
        self.swapped += more.swapped;
        self.unreadable += more.unreadable;
        self.unknown += more.unknown;
    }
}

/// What a step of a search found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    /// In address order.
    pub hits: Vec<Hit>,
    /// Where the next step goes on; `None` once all of the memory was looked at.
    pub next: Option<u64>,
    /// Bytes looked at.
    pub read: u64,
    pub left_out: LeftOut,
}

/// Looks for contents in a program's memory, without changing what it has in
/// RAM.
pub trait ContentSearcher: Send + Sync {
    /// Looks for `what` from the address `from` on, for about a tenth of a
    /// second or until there are `limit` hits.
    fn look(&self, what: &Pattern, from: u64, limit: usize) -> Result<Step, String>;
}

/// Why bytes cannot be read.
pub enum Refused {
    /// This page cannot be. The search goes on after it.
    Page,
    /// None can be, for this reason.
    All(String),
}

/// Memory to search: what of it to read, and its bytes.
pub trait Memory {
    /// Looks at `[pos, end)`, which lies in one mapping, or only at a first part
    /// of it, and returns where that part ends: after `pos`. Adds to `parts`
    /// what there is to read of it, `[start, end)`, in address order.
    fn next_part(&mut self, pos: u64, end: u64, parts: &mut Vec<(u64, u64)>) -> Result<u64, String>;

    /// What is not to be read of `[start, end)` though it holds something, of
    /// the part looked at last.
    fn left_out(&self, start: u64, end: u64) -> LeftOut;

    /// Reads the bytes at `at`, the first ones that fit `buf` at least, and
    /// returns how many.
    fn read(&self, at: u64, buf: &mut [u8]) -> Result<usize, Refused>;
}

/// Looks for `what` in the mappings `maps` of `mem`, `[start, end)` in address
/// order, from the address `from` on: until there are `limit` hits, or a part is
/// done and `enough` says that this is enough for one step.
///
/// Another process may have asked for it, through `memlive serve`. So `what` is
/// checked here, whoever made it, and there are never more than [`MAX_HITS`]
/// hits.
pub fn step(
    mem: &mut dyn Memory,
    maps: impl IntoIterator<Item = (u64, u64)>,
    what: &Pattern,
    from: u64,
    limit: usize,
    mut enough: impl FnMut() -> bool,
) -> Result<Step, String> {
    what.check()?;
    let page_of = |at: u64| at & !(PAGE_SIZE - 1);
    let mut sweep = Sweep::new(what, from, limit.min(MAX_HITS));
    let mut out = Step::default();
    let mut parts = Vec::new();
    'memory: for (start, end) in maps {
        let mut pos = start.max(page_of(from));
        while pos < end {
            parts.clear();
            let stop = mem.next_part(pos, end, &mut parts)?;
            debug_assert!(stop > pos);
            for &(start, end) in &parts {
                let mut at = start;
                while at < end && !sweep.is_full() {
                    let len = (end - at).min(PIECE as u64) as usize;
                    at = match sweep.read(at, len, |buf| mem.read(at, buf)) {
                        Ok(n @ 1..) => at + n as u64,
                        Ok(_) | Err(Refused::Page) => {
                            let after = page_of(at).saturating_add(PAGE_SIZE).min(end);
                            out.left_out.unreadable += after - at;
                            after
                        }
                        Err(Refused::All(why)) => return Err(why),
                    };
                }
            }
            if sweep.is_full() || enough() {
                // Less memory than `what` is long may have been looked at: then
                // the step goes on, or the next would be this one again.
                let next = sweep.goes_on_at(stop);
                if next > from {
                    out.left_out += mem.left_out(pos, page_of(next).clamp(pos, stop));
                    out.next = Some(next);
                    break 'memory;
                }
            }
            out.left_out += mem.left_out(pos, stop);
            pos = stop;
        }
    }
    if out.next.is_none() {
        sweep.finish();
    }
    out.read = sweep.passed;
    out.hits = sweep.hits;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(b: &[u8]) -> Option<Result<Pattern, String>> {
        Some(Ok(Pattern::Bytes(b.to_vec())))
    }

    fn number(wide: u64, narrow: Option<u32>, float: bool) -> Option<Result<Pattern, String>> {
        Some(Ok(Pattern::Number(Number { wide, narrow, float })))
    }

    #[test]
    fn text_is_what_stands_between_the_quotes() {
        assert_eq!(Pattern::parse("\"user=\""), bytes(b"user="));
        assert_eq!(Pattern::parse("\"user="), bytes(b"user="), "the closing quote may be missing");
        assert_eq!(Pattern::parse(" \" two  spaces \"  "), bytes(b" two  spaces "));
        assert_eq!(Pattern::parse("\"open "), bytes(b"open "), "a space typed is a space");
        assert_eq!(Pattern::parse("\"say \"hi\"\""), bytes(b"say \"hi\""));
        assert_eq!(Pattern::parse("\"żółw"), bytes("żółw".as_bytes()));
        for none in ["\"", "\"\""] {
            assert_eq!(Pattern::parse(none), Some(Err("there is nothing to search for".into())));
        }
        let long = format!("\"{}\"", "x".repeat(MAX_PATTERN + 1));
        assert!(Pattern::parse(&long).unwrap().unwrap_err().contains("too many"));
    }

    #[test]
    fn bytes_are_hex_digits_with_spaces_or_without() {
        for typed in ["x:de ad be ef", "x:deadbeef", "x: DE ad  beef ", "x:d e a d be ef"] {
            assert_eq!(Pattern::parse(typed), bytes(&[0xde, 0xad, 0xbe, 0xef]), "{typed}");
        }
        assert!(Pattern::parse("x:dea").unwrap().unwrap_err().contains("two digits for each byte"));
        assert!(Pattern::parse("x:0xde").unwrap().unwrap_err().contains("'x' is not a hex digit"));
        assert!(Pattern::parse("x:").unwrap().is_err());
        assert_eq!(Pattern::parse("x::grow"), None, "a name");
    }

    #[test]
    fn a_number_is_the_words_that_hold_it() {
        assert_eq!(Pattern::parse("=42"), number(42, Some(42), false));
        assert_eq!(Pattern::parse("= 0xFFffFFff"), number(0xffff_ffff, Some(0xffff_ffff), false));
        assert_eq!(Pattern::parse("=0x7f3a2c04c010"), number(0x7f3a_2c04_c010, None, false));
        assert_eq!(Pattern::parse("=-1"), number(u64::MAX, Some(u32::MAX), false));
        assert_eq!(Pattern::parse("=-0x80000001"), number((-0x8000_0001i64) as u64, None, false));
        assert_eq!(Pattern::parse("=-9223372036854775808"), number(1 << 63, None, false));
        assert_eq!(Pattern::parse("=18446744073709551615"), number(u64::MAX, None, false));
        for far in ["=18446744073709551616", "=-9223372036854775809", "=0x10000000000000000"] {
            assert!(Pattern::parse(far).unwrap().unwrap_err().contains("too large for 8 bytes"), "{far}");
        }
        for none in ["=", "=-", "=0x", "=4 2", "=--1", "=0x-1", "=x", "=12K", "=1.2.3", "=inf", "=e5", "=-nan", "=."] {
            assert!(Pattern::parse(none).unwrap().unwrap_err().contains("is not a number"), "{none}");
        }
    }

    #[test]
    fn a_number_with_a_point_is_a_double_and_a_float() {
        assert_eq!(Pattern::parse("=2.5"), number(2.5f64.to_bits(), Some(2.5f32.to_bits()), true));
        assert_eq!(Pattern::parse("=-.5"), number((-0.5f64).to_bits(), Some((-0.5f32).to_bits()), true));
        // The float nearest to the number, which is not the double.
        assert_eq!(Pattern::parse("=0.1"), number(0.1f64.to_bits(), Some(0.1f32.to_bits()), true));
        assert_eq!(Pattern::parse("=1e300"), number(1e300f64.to_bits(), None, true), "no float is as large");
        assert_eq!(Pattern::parse("=1e-300"), number(1e-300f64.to_bits(), None, true), "nor as small");
        assert_eq!(Pattern::parse("=0.0"), number(0, Some(0), true));
        assert!(Pattern::parse("=1e999").unwrap().unwrap_err().contains("too large for a double"));
    }

    #[test]
    fn names_sizes_and_threads_are_no_contents() {
        for other in ["make_name", "size 1K-4K", ">1M", "tid 12", "xor", "", "  "] {
            assert_eq!(Pattern::parse(other), None, "{other:?}");
        }
    }

    fn hits(pattern: &str, at: u64, memory: &[u8]) -> Vec<(u64, u32)> {
        let pattern = Pattern::parse(pattern).unwrap().unwrap();
        pattern.find_in(at, memory).iter().map(|h| (h.at, h.len)).collect()
    }

    #[test]
    fn hits_do_not_overlap() {
        assert_eq!(hits("\"aa", 0x1000, b"aaaaa"), [(0x1000, 2), (0x1002, 2)]);
        assert_eq!(hits("\"abc", 0x1000, b"abcabxabc"), [(0x1000, 3), (0x1006, 3)]);
    }

    #[test]
    fn every_byte_of_what_overlaps_is_part_of_it() {
        let parts = |typed: &str, bytes: &[u8]| Pattern::parse(typed).unwrap().unwrap().covers(0x1000, bytes);
        assert_eq!(parts("\"aa", b"aaaaa.aa.a"), [(0x1000, 0x1005), (0x1006, 0x1008)]);
        assert_eq!(parts("\"abab", b"ababab"), [(0x1000, 0x1006)]);
        assert_eq!(parts("\"none", b"nothing"), []);
        let words = [7u32, 5, 5, 0, 5, 0].map(u32::to_le_bytes).concat();
        assert_eq!(parts("=5", &words), [(0x1004, 0x1018)], "a word of 4 bytes, then two of 8");
    }

    #[test]
    fn bytes_read_again_hold_it_or_not() {
        let is = |typed: &str, bytes: &[u8]| Pattern::parse(typed).unwrap().unwrap().is(bytes);
        assert!(is("\"user", b"user") && !is("\"user", b"used"));
        assert!(is("=-1", &[0xff; 4]) && is("=-1", &[0xff; 8]) && !is("=-1", &[0xff, 0xff, 0xff, 0]));
        assert!(is("=0x100000000", &(1u64 << 32).to_le_bytes()) && !is("=0x100000000", &[0; 4]));
    }

    #[test]
    fn numbers_are_found_as_aligned_words_of_either_size() {
        let mut m = Vec::new();
        m.extend(42u64.to_le_bytes()); // 0x1000: one word of 8
        m.extend([7, 0, 0, 0, 42, 0, 0, 0]); // 0x1008: 42 in its upper half
        m.extend([42, 0, 0, 0, 7, 0, 0, 0]); // 0x1010: in its lower half
        m.extend([0, 42, 0, 0, 0, 0, 0, 0]); // 0x1018: not at a word's address
        m.extend([42, 0, 0, 0, 42, 0, 0, 0]); // 0x1020: twice
        m.extend(42u32.to_le_bytes()); // 0x1028: memory ends in a word
        let four_and_eight = [(0x1000, 8), (0x100c, 4), (0x1010, 4), (0x1020, 4), (0x1024, 4), (0x1028, 4)];
        assert_eq!(hits("=42", 0x1000, &m), four_and_eight);
        let m = [(-2i64).to_le_bytes(), [0xfe, 0xff, 0xff, 0xff, 0, 0, 0, 0]].concat();
        assert_eq!(hits("=-2", 0x1000, &m), [(0x1000, 8), (0x1008, 4)], "the halves of -2 are not -2");
        let m = [2.5f64.to_le_bytes().as_slice(), &1u32.to_le_bytes(), &2.5f32.to_le_bytes()].concat();
        assert_eq!(hits("=2.5", 0x1000, &m), [(0x1000, 8), (0x100c, 4)]);
        assert_eq!(hits("=0x100000002", 0x1000, &[2, 0, 0, 0, 1, 0, 0, 0]), [(0x1000, 8)]);
    }

    #[test]
    fn what_a_number_was_found_as_is_named() {
        let of = |s: &str, len| Pattern::parse(s).unwrap().unwrap().found_as(len);
        assert_eq!((of("=1", 8), of("=1", 4)), (Some("8 bytes"), Some("4 bytes")));
        assert_eq!((of("=1.5", 8), of("=1.5", 4)), (Some("a double"), Some("a float")));
        assert_eq!(of("\"1", 1), None);
    }

    /// Bytes of few different values, so that a pattern taken from them is
    /// found often, also across borders, and overlaps itself.
    fn memory(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 32) as u8 % 3
            })
            .collect()
    }

    /// What to look for, and how many hits to give, may come from a process that
    /// is not trusted.
    #[test]
    fn a_step_is_bounded_whatever_is_asked_for() {
        let bytes = vec![0; 2 * MAX_HITS * 8];
        let state = vec![State::There; bytes.len().div_ceil(PAGE)];
        let mut mem = Pages { bytes: &bytes, state: &state, read_at_most: usize::MAX, pages_at_once: 1024 };
        let maps = [(BASE, BASE + (bytes.len() / PAGE * PAGE) as u64)];
        let mut look = |what: &Pattern| step(&mut mem, maps, what, 0, usize::MAX, || false);
        assert_eq!(look(&Pattern::Bytes(Vec::new())), Err("there is nothing to search for".into()));
        let long = Pattern::Bytes(vec![0; MAX_PATTERN + 1]);
        assert_eq!(look(&long), Err("1025 bytes are too many to search for (at most 1024)".into()));
        let full = look(&Pattern::parse("=0").unwrap().unwrap()).unwrap();
        assert_eq!((full.hits.len(), full.next), (MAX_HITS, Some(BASE + 8 * MAX_HITS as u64)));
    }

    /// Pages of a program that are in RAM or not, read in short pieces and
    /// looked at in parts of a few pages.
    struct Pages<'a> {
        bytes: &'a [u8],
        state: &'a [State],
        read_at_most: usize,
        pages_at_once: u64,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        There,
        Absent,
        Swapped,
        Refused,
    }

    const BASE: u64 = 0x7f00_0000_0000;
    const PAGE: usize = PAGE_SIZE as usize;

    impl Pages<'_> {
        fn states(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, State)> {
            (start..end).step_by(PAGE).map(|at| (at, self.state[(at - BASE) as usize / PAGE]))
        }
    }

    impl Memory for Pages<'_> {
        fn next_part(&mut self, pos: u64, end: u64, parts: &mut Vec<(u64, u64)>) -> Result<u64, String> {
            let stop = end.min(pos + self.pages_at_once * PAGE_SIZE);
            let held = self.states(pos, stop).filter(|(_, s)| matches!(s, State::There | State::Refused));
            parts.extend(held.map(|(at, _)| (at, at + PAGE_SIZE)));
            Ok(stop)
        }

        fn left_out(&self, start: u64, end: u64) -> LeftOut {
            let swapped = self.states(start, end).filter(|(_, s)| *s == State::Swapped).count() as u64;
            LeftOut { swapped: swapped * PAGE_SIZE, ..LeftOut::default() }
        }

        fn read(&self, at: u64, buf: &mut [u8]) -> Result<usize, Refused> {
            let from = (at - BASE) as usize;
            match self.state[from / PAGE] {
                State::There => {
                    let n = buf.len().min(self.read_at_most);
                    buf[..n].copy_from_slice(&self.bytes[from..from + n]);
                    Ok(n)
                }
                State::Refused => Err(Refused::Page),
                _ => panic!("a page that is not in RAM was read"),
            }
        }
    }

    /// Whatever the sizes of reads, parts and steps, and the number of hits a
    /// step may give, and wherever pages are missing, the steps find together
    /// what a search through each stretch of memory at once finds: every hit,
    /// each once, in address order. And they count each byte once.
    #[test]
    fn borders_neither_lose_nor_repeat_a_hit() {
        const COUNT: usize = 8;
        for seed in 1..40u64 {
            let mut bytes = vec![7; COUNT * PAGE];
            // What is found often lies around the borders of pages.
            for page in 0..=COUNT {
                let around = (page * PAGE).saturating_sub(96)..(page * PAGE + 96).min(bytes.len());
                let some = memory(seed * 64 + page as u64, around.len());
                bytes[around].copy_from_slice(&some);
            }
            let state: Vec<State> = memory(seed, COUNT)
                .iter()
                .enumerate()
                .map(|(i, n)| match (n, i) {
                    _ if seed % 4 == 0 => State::There,
                    (1, i) => [State::Absent, State::Swapped, State::Refused][i % 3],
                    _ => State::There,
                })
                .collect();
            let count = |of: State| state.iter().filter(|s| **s == of).count() as u64 * PAGE_SIZE;
            let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            let number = |wide, narrow| Pattern::Number(Number { wide, narrow, float: false });
            let patterns = [
                Pattern::Bytes(bytes[PAGE..PAGE + 1].to_vec()),
                Pattern::Bytes(bytes[PAGE..PAGE + 3].to_vec()),
                Pattern::Bytes(bytes[2 * PAGE - 5..2 * PAGE + 4].to_vec()),
                Pattern::Bytes(bytes[3 * PAGE - 80..3 * PAGE + 80].to_vec()),
                // Longer than some steps look at.
                Pattern::Bytes(bytes[4 * PAGE - 512..4 * PAGE + 512].to_vec()),
                number(word(PAGE), Some(word(PAGE) as u32)),
                number(word(2 * PAGE - 8), Some(word(2 * PAGE) as u32)),
                number(word(PAGE + 16), None),
            ];
            // Two mappings that touch.
            let maps = [(BASE, BASE + 3 * PAGE_SIZE), (BASE + 3 * PAGE_SIZE, BASE + COUNT as u64 * PAGE_SIZE)];
            for p in &patterns {
                let mut whole = Vec::new();
                let mut page = 0;
                while page < COUNT {
                    let len = state[page..].iter().take_while(|s| **s == State::There).count();
                    whole.extend(p.find_in(BASE + (page * PAGE) as u64, &bytes[page * PAGE..(page + len) * PAGE]));
                    page += len.max(1);
                }
                for (read_at_most, pages_at_once, parts, limit) in
                    [(PAGE, 1, 1, 1000), (512, 2, 1, 2), (4096, 3, 2, 1), (8, 1, 1, 1000), (64, 8, 1000, 1000)]
                {
                    let mut mem = Pages { bytes: &bytes, state: &state, read_at_most, pages_at_once };
                    let (mut from, mut found, mut read, mut left_out) = (0, Vec::new(), 0, LeftOut::default());
                    loop {
                        let mut done = 0;
                        let enough = || {
                            done += 1;
                            done >= parts
                        };
                        let s = step(&mut mem, maps, p, from, limit, enough).unwrap();
                        assert!(s.hits.len() <= limit);
                        found.extend(s.hits);
                        read += s.read;
                        left_out += s.left_out;
                        match s.next {
                            Some(next) if next > from => from = next,
                            Some(next) => panic!("the search stays at {next:#x}"),
                            None => break,
                        }
                    }
                    let sizes = format!("seed {seed}, {p:?}, {read_at_most}, {pages_at_once}, {parts}, {limit}");
                    assert_eq!(found, whole, "{sizes}");
                    let all = (count(State::There), count(State::Swapped), count(State::Refused));
                    assert_eq!((read, left_out.swapped, left_out.unreadable), all, "{sizes}");
                }
            }
        }
    }

    /// A search that cannot read the program at all ends, with the reason.
    #[test]
    fn a_search_without_access_says_why() {
        struct Closed;
        impl Memory for Closed {
            fn next_part(&mut self, pos: u64, end: u64, parts: &mut Vec<(u64, u64)>) -> Result<u64, String> {
                parts.push((pos, end));
                Ok(end)
            }
            fn left_out(&self, _: u64, _: u64) -> LeftOut {
                LeftOut::default()
            }
            fn read(&self, _: u64, _: &mut [u8]) -> Result<usize, Refused> {
                Err(Refused::All("no access".into()))
            }
        }
        let p = Pattern::Bytes(b"a".to_vec());
        assert_eq!(step(&mut Closed, [(BASE, BASE + PAGE_SIZE)], &p, 0, 1, || false), Err("no access".into()));
        assert_eq!(step(&mut Closed, [], &p, 0, 1, || false), Ok(Step::default()), "no memory, nothing to read");
    }
}
