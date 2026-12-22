//! Where a recording comes from: the fixed prefix of its header, which
//! every build reads, whatever the recording's format version.
//!
//! The magic number and the version are followed by the prefix's length (4
//! bytes, little-endian) and the prefix: UTF-8 text, one `key=value` line
//! per fact, each line ended by a newline. That form never changes. A new
//! fact is a new key, and a reader passes over the keys it does not know,
//! so a build of any version reads the prefix of a recording of any other.
//! A build that cannot read a recording's version still learns who wrote
//! it, and its refusal names that build, which can. Every version this
//! build recognizes has the prefix: it came with version 23, and the files
//! of versions before 27 begin with other magic numbers.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::file::{FILE_MAGIC, OLDEST, VERSION};

/// Refuse a prefix claiming to be larger than this: a damaged length must
/// not make a reader allocate much. The facts take a few hundred bytes.
const MAX_BYTES: u32 = 1 << 20;

/// Who wrote a recording, on which machine, and how changes were collected.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Origin {
    /// The program that wrote the recording, with its version: "memlive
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
    /// "/proc, read 10 times per second" and why not eBPF.
    pub collection: String,
    /// The boot of that machine during which it was, as the kernel names it: a
    /// random number, new at each boot. Event times count from the boot, so
    /// they compare between recordings that have the same one. Empty where it
    /// is not known.
    pub boot: String,
    /// The opening that these facts and the rest of the header were read from
    /// was damaged, so each of them can be wrong. A recording made of that one
    /// says so too.
    pub doubtful: bool,
}

impl Origin {
    /// The prefix's text: a `key=value` line per fact that is known.
    pub fn encode(&self) -> Vec<u8> {
        let page_size = self.page_size.to_string();
        let doubtful = if self.doubtful { "yes" } else { "" };
        let facts = [
            ("tool", self.tool.as_str()),
            ("commit", &self.commit),
            ("arch", &self.arch),
            ("page_size", &page_size),
            ("collection", &self.collection),
            ("boot_id", &self.boot),
            ("doubtful", doubtful),
        ];
        let mut text = String::new();
        for (key, value) in facts.into_iter().filter(|(_, value)| !value.is_empty()) {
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
                "boot_id" => origin.boot = value,
                "doubtful" => origin.doubtful = value == "yes",
                _ => {}
            }
        }
        origin
    }

    /// The build that wrote the recording, in words: "memlive 0.1.0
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

/// Writes the prefix (its length, then its text), after the version.
pub(crate) fn write(out: &mut impl Write, origin: &Origin) -> Result<()> {
    let text = origin.encode();
    // A reader refuses a larger one as damaged.
    if text.len() > MAX_BYTES as usize {
        bail!("the part about who wrote the recording takes {} bytes, which is more than it may", text.len());
    }
    out.write_all(&(text.len() as u32).to_le_bytes())?;
    out.write_all(&text)?;
    Ok(())
}

/// Reads the magic number and the format version, with which every recording
/// starts.
pub(crate) fn read_version(input: &mut impl Read) -> Result<u32> {
    let mut start = [0u8; 12];
    input.read_exact(&mut start).context("cannot read the file header")?;
    if start.starts_with(b"\x7fELF") {
        bail!("this is a program or a core file, not a memlive recording. To look at a core file, use `memlive core`");
    }
    if &start[0..8] != FILE_MAGIC {
        bail!("this is not a memlive recording");
    }
    Ok(u32::from_le_bytes(start[8..12].try_into().expect("4 bytes")))
}

/// Reads the start of a recording, which every build reads: the magic
/// number, the format version and who wrote it, with the bytes its prefix
/// took.
pub(crate) fn read_start(input: &mut impl Read) -> Result<(u32, Origin, u64)> {
    let version = read_version(input)?;
    let mut len = [0u8; 4];
    input.read_exact(&mut len).context("cannot read who wrote the recording")?;
    let len = u32::from_le_bytes(len);
    if len > MAX_BYTES {
        bail!("the file header is damaged: in format {version}, it cannot hold {len} bytes about who wrote it");
    }
    let mut text = vec![0u8; len as usize];
    input.read_exact(&mut text).context("cannot read who wrote the recording")?;
    Ok((version, Origin::decode(&text), 4 + len as u64))
}

/// The format version of the recording at `path`, and who wrote it, which
/// every build reads whatever the version.
pub fn of_recording(path: &Path) -> Result<(u32, Origin)> {
    let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let (version, origin, _) = read_start(&mut file)?;
    Ok((version, origin))
}

/// Why this build does not read a recording of `version`, which `origin`
/// wrote: it names that build, which does, and the versions this one reads.
pub(crate) fn refusal(version: u32, origin: &Origin) -> String {
    format!("written by {} in format {version}, but this memlive reads {}", origin.build(), formats(OLDEST, VERSION))
}

/// The versions from `oldest` to `newest`, in words.
fn formats(oldest: u32, newest: u32) -> String {
    if oldest == newest { format!("format {newest}") } else { format!("formats {oldest} to {newest}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> Origin {
        Origin {
            tool: "memlive 0.1.0".into(),
            commit: "0fa42b2c1d3e5f60718293a4b5c6d7e8f9012345-dirty".into(),
            arch: "x86_64".into(),
            page_size: 4096,
            collection: "eBPF + agent + /proc each 1s".into(),
            boot: "5a4e1c0b-2f7d-4c39-9a61-0d3b8e5f7a21".into(),
            doubtful: false,
        }
    }

    /// Whoever asks for a report of a core file is told what shows one.
    #[test]
    fn a_core_file_is_refused_with_the_command_for_it() {
        let refused = |start: &[u8]| read_start(&mut &*start).unwrap_err().to_string();
        assert!(refused(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x04\0").contains("`memlive core`"));
        assert_eq!(refused(b"GNU ld script"), "this is not a memlive recording");
    }

    #[test]
    fn the_prefix_is_lines_of_text_that_read_back() {
        let text = origin().encode();
        assert_eq!(
            String::from_utf8(text.clone()).unwrap(),
            "tool=memlive 0.1.0\ncommit=0fa42b2c1d3e5f60718293a4b5c6d7e8f9012345-dirty\narch=x86_64\npage_size=4096\n\
             collection=eBPF + agent + /proc each 1s\nboot_id=5a4e1c0b-2f7d-4c39-9a61-0d3b8e5f7a21\n"
        );
        assert_eq!(Origin::decode(&text), origin());
        let doubtful = Origin { doubtful: true, boot: String::new(), ..origin() };
        assert_eq!(Origin::decode(&doubtful.encode()), doubtful);
    }

    /// A later build may add facts and an earlier one may lack some: keys
    /// not known are passed over, missing ones stay empty, a value keeps
    /// the `=` it holds, and no value spans lines or holds an escape.
    #[test]
    fn a_reader_takes_what_it_knows_from_any_build() {
        let text = b"kernel=7.0\ntool=memlive 9.0\nnot a fact\ncollection=a=b \x1b[31mred\npage_size=16384\n";
        let read = Origin::decode(text);
        assert_eq!(
            read,
            Origin {
                tool: "memlive 9.0".into(),
                page_size: 16384,
                collection: "a=b  [31mred".into(),
                ..Origin::default()
            }
        );
        let o = Origin { collection: "polling /proc\n(eBPF: no)".into(), ..origin() };
        assert_eq!(Origin::decode(&o.encode()).collection, "polling /proc (eBPF: no)");
    }

    #[test]
    fn the_versions_read_are_named_in_words() {
        assert_eq!((formats(32, 32), formats(32, 34)), ("format 32".into(), "formats 32 to 34".into()));
    }

    #[test]
    fn the_build_is_named_in_words() {
        assert_eq!(origin().build(), "memlive 0.1.0 (commit 0fa42b2c1d3e-dirty, x86_64)");
        let o = Origin { commit: "unknown".into(), arch: String::new(), ..origin() };
        assert_eq!(o.build(), "memlive 0.1.0 (commit unknown)");
        assert_eq!(Origin::default().build(), "an unnamed program");
    }
}
