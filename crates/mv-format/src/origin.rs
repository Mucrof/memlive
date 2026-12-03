//! Where a recording comes from: the fixed prefix of its header, which
//! every build reads, whatever the recording's format version.
//!
//! From version 23 on, the magic number and the version are followed by
//! the prefix's length (4 bytes, little-endian) and the prefix: UTF-8 text,
//! one `key=value` line per fact, each line ended by a newline. That form
//! never changes. A new fact is a new key, and a reader passes over the
//! keys it does not know, so a build of any version reads the prefix of a
//! recording of any other. A build that cannot read a recording's version
//! still learns who wrote it, and its refusal names that build, which can.
//!
//! Versions before 23 have no prefix. Their header, in postcard like the
//! rest of the file, began with the same five fields in all of them: the
//! version, the tool, the wall-clock and the monotonic time of creation,
//! and the host. That is what a refusal can say of them.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::file::{FILE_MAGIC, VERSION};

/// The first format version whose recordings carry the prefix.
pub const FIRST_VERSION: u32 = 23;

/// Refuse a prefix claiming to be larger than this: a damaged length must
/// not make a reader allocate much. The facts take a few hundred bytes.
const MAX_BYTES: u32 = 1 << 20;

/// Who wrote a recording, on which machine, and how changes were collected.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Origin {
    /// The program that wrote the recording, with its version: "mviewer
    /// 0.1.0".
    pub tool: String,
    /// The commit it was built from: the commit's hash, followed by
    /// "-dirty" when tracked files differed from it, or "unknown" for a
    /// build made without git (from a source archive).
    pub commit: String,
    /// The architecture of the machine where changes were collected, as
    /// Rust names it: "x86_64", "aarch64".
    pub arch: String,
    /// The page size of that machine, in bytes.
    pub page_size: u64,
    /// How changes were collected: "eBPF + agent + /proc each 1s", or
    /// "polling /proc 10 Hz" and why not eBPF.
    pub collection: String,
}

impl Origin {
    /// The prefix's text: a `key=value` line per fact.
    pub fn encode(&self) -> Vec<u8> {
        let page_size = self.page_size.to_string();
        let facts = [
            ("tool", self.tool.as_str()),
            ("commit", &self.commit),
            ("arch", &self.arch),
            ("page_size", &page_size),
            ("collection", &self.collection),
        ];
        let mut text = String::new();
        for (key, value) in facts {
            text.push_str(key);
            text.push('=');
            text.push_str(&one_line(value));
            text.push('\n');
        }
        text.into_bytes()
    }

    /// Reads the prefix's text, whichever build wrote it: keys it does not
    /// know are passed over, and a fact that is missing stays empty.
    pub fn decode(text: &[u8]) -> Origin {
        let mut origin = Origin::default();
        for line in String::from_utf8_lossy(text).lines() {
            let Some((key, value)) = line.split_once('=') else { continue };
            let value = one_line(value);
            match key {
                "tool" => origin.tool = value,
                "commit" => origin.commit = value,
                "arch" => origin.arch = value,
                "page_size" => origin.page_size = value.parse().unwrap_or(0),
                "collection" => origin.collection = value,
                _ => {}
            }
        }
        origin
    }

    /// The build that wrote the recording, in words: "mviewer 0.1.0
    /// (commit 0fa42b2c1d3e, x86_64)". Twelve digits of the hash name the
    /// commit well enough to check it out.
    pub fn build(&self) -> String {
        let mut about = Vec::new();
        if !self.commit.is_empty() {
            let (hash, rest) = self.commit.split_at(self.commit.find('-').unwrap_or(self.commit.len()));
            let hash = if hash.len() > 12 && hash.bytes().all(|b| b.is_ascii_hexdigit()) { &hash[..12] } else { hash };
            about.push(format!("commit {hash}{rest}"));
        }
        if !self.arch.is_empty() {
            about.push(self.arch.clone());
        }
        let tool = if self.tool.is_empty() { "an unnamed program" } else { &self.tool };
        match about.is_empty() {
            true => tool.to_string(),
            false => format!("{tool} ({})", about.join(", ")),
        }
    }
}

/// A value as one line of text, safe to print: control characters (a
/// newline would end the line, an escape sequence would reach the
/// terminal) become spaces.
fn one_line(value: &str) -> String {
    value.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// Writes the prefix (its length, then its text), after the version;
/// returns the bytes it took.
pub(crate) fn write(out: &mut impl Write, origin: &Origin) -> Result<u64> {
    let text = origin.encode();
    // A reader refuses a larger one as damaged.
    if text.len() > MAX_BYTES as usize {
        bail!("who wrote the recording takes {} bytes, more than a recording can hold", text.len());
    }
    out.write_all(&(text.len() as u32).to_le_bytes())?;
    out.write_all(&text)?;
    Ok(4 + text.len() as u64)
}

/// Reads the start of a recording, which every build reads: the magic
/// number, the format version and, from version 23 on, who wrote it, with
/// the bytes its prefix took (`None` before version 23).
pub(crate) fn read_start(input: &mut impl Read) -> Result<(u32, Option<(Origin, u64)>)> {
    let mut start = [0u8; 12];
    input.read_exact(&mut start).context("reading the file header")?;
    if &start[0..8] != FILE_MAGIC {
        bail!("not an mviewer recording (bad magic number)");
    }
    let version = u32::from_le_bytes(start[8..12].try_into().expect("4 bytes"));
    if version < FIRST_VERSION {
        return Ok((version, None));
    }
    let mut len = [0u8; 4];
    input.read_exact(&mut len).context("reading who wrote the recording")?;
    let len = u32::from_le_bytes(len);
    if len > MAX_BYTES {
        bail!("damaged file header (format {version}, who wrote it said to take {len} bytes)");
    }
    let mut text = vec![0u8; len as usize];
    input.read_exact(&mut text).context("reading who wrote the recording")?;
    Ok((version, Some((Origin::decode(&text), 4 + len as u64))))
}

/// The format version of the recording at `path`, and who wrote it, which
/// every build reads whatever the version; `None` for a version before 23,
/// which does not say.
pub fn of_recording(path: &Path) -> Result<(u32, Option<Origin>)> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let (version, origin) = read_start(&mut file)?;
    Ok((version, origin.map(|(o, _)| o)))
}

/// Why this build does not read a recording of `version`, which `origin`
/// wrote: it names that build, which does.
pub(crate) fn refusal(version: u32, origin: &Origin) -> String {
    format!("written by {}, format {version}; this build reads format {VERSION}", origin.build())
}

/// Why this build does not read a recording of `version`, before 23: what
/// its header says of the build that wrote it, read from `input` where the
/// header starts (its length, then postcard), if it can be read.
pub(crate) fn refusal_before_prefix(version: u32, input: &mut impl Read) -> String {
    let said = (|| {
        let mut len = [0u8; 4];
        input.read_exact(&mut len).ok()?;
        // The five fields come first, and take far less than this.
        let mut raw = vec![0u8; u32::from_le_bytes(len).min(4096) as usize];
        input.read_exact(&mut raw).ok()?;
        let ((_, tool, created_ms, _, host), _) =
            postcard::take_from_bytes::<(u32, String, u64, u64, String)>(&raw).ok()?;
        Some(format!("written by {} on {} at {}, ", one_line(&tool), one_line(&host), utc(created_ms)))
    })();
    format!(
        "{}format {version}, which does not name the commit of its build; this build reads format {VERSION}",
        said.unwrap_or_default()
    )
}

/// A time in milliseconds since 1970 as "YYYY-MM-DD HH:MM UTC": the date
/// from the count of days, by Howard Hinnant's `civil_from_days`.
fn utc(ms: u64) -> String {
    let secs = ms / 1000;
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02} UTC", secs % 86_400 / 3_600, secs % 3_600 / 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> Origin {
        Origin {
            tool: "mviewer 0.1.0".into(),
            commit: "0fa42b2c1d3e5f60718293a4b5c6d7e8f9012345-dirty".into(),
            arch: "x86_64".into(),
            page_size: 4096,
            collection: "eBPF + agent + /proc each 1s".into(),
        }
    }

    #[test]
    fn the_prefix_is_lines_of_text_that_read_back() {
        let text = origin().encode();
        assert_eq!(
            String::from_utf8(text.clone()).unwrap(),
            "tool=mviewer 0.1.0\ncommit=0fa42b2c1d3e5f60718293a4b5c6d7e8f9012345-dirty\narch=x86_64\npage_size=4096\n\
             collection=eBPF + agent + /proc each 1s\n"
        );
        assert_eq!(Origin::decode(&text), origin());
    }

    /// A later build may add facts and an earlier one may lack some: keys
    /// not known are passed over, missing ones stay empty, a value keeps
    /// the `=` it holds, and no value spans lines or holds an escape.
    #[test]
    fn a_reader_takes_what_it_knows_from_any_build() {
        let text = b"kernel=7.0\ntool=mviewer 9.0\nnot a fact\ncollection=a=b \x1b[31mred\npage_size=16384\n";
        let read = Origin::decode(text);
        assert_eq!(
            read,
            Origin {
                tool: "mviewer 9.0".into(),
                page_size: 16384,
                collection: "a=b  [31mred".into(),
                ..Origin::default()
            }
        );
        let o = Origin { collection: "polling /proc\n(eBPF: no)".into(), ..origin() };
        assert_eq!(Origin::decode(&o.encode()).collection, "polling /proc (eBPF: no)");
    }

    #[test]
    fn the_build_is_named_in_words() {
        assert_eq!(origin().build(), "mviewer 0.1.0 (commit 0fa42b2c1d3e-dirty, x86_64)");
        let o = Origin { commit: "unknown".into(), arch: String::new(), ..origin() };
        assert_eq!(o.build(), "mviewer 0.1.0 (commit unknown)");
        assert_eq!(Origin::default().build(), "an unnamed program");
    }

    #[test]
    fn times_are_dates_in_utc() {
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        // 2000-02-29, a leap day of a year divisible by 400.
        assert_eq!(utc(951_782_400_000 + 13 * 3_600_000 + 7 * 60_000 + 59_999), "2000-02-29 13:07 UTC");
        assert_eq!(utc(1_796_256_000_000), "2026-12-03 00:00 UTC");
    }
}
