//! Parsers for the text files under `/proc/<pid>/`.
//!
//! They take the file contents as a string so that they can be tested
//! against captured kernel output without a live process.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use mlv_core::vma::{Perms, Vma, classify};
use mlv_core::{Counters, VmaUsage};

/// Splits off the next space-separated field. The kernel pads maps fields
/// with ASCII spaces only, so this scans bytes rather than Unicode
/// whitespace, which made parsing several times faster on large maps files.
fn take<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let bytes = rest.as_bytes();
    let start = bytes.iter().position(|&b| b != b' ' && b != b'\t')?;
    let len = bytes[start..].iter().position(|&b| b == b' ' || b == b'\t').unwrap_or(bytes.len() - start);
    let field = &rest[start..start + len];
    *rest = &rest[start + len..];
    Some(field)
}

fn parse_range(field: &str) -> Option<(u64, u64)> {
    let (a, b) = field.split_once('-')?;
    Some((u64::from_str_radix(a, 16).ok()?, u64::from_str_radix(b, 16).ok()?))
}

/// Parses one line of `/proc/<pid>/maps` (also the header line of each
/// entry in `smaps`):
///
/// ```text
/// 7f3a8e000000-7f3a8e028000 r--p 00000000 08:01 1786   /usr/lib/x86_64-linux-gnu/libc.so.6
/// ```
///
/// The path is everything after the inode, and may itself contain spaces
/// (and a ` (deleted)` suffix when the file was removed).
pub fn parse_maps_line(line: &str) -> Result<Vma> {
    let mut rest = line;
    let range = take(&mut rest).context("missing address range")?;
    let (start, end) = parse_range(range).with_context(|| format!("bad address range {range:?}"))?;
    let perms_f = take(&mut rest).context("missing permissions")?;
    let perms = Perms::parse(perms_f).with_context(|| format!("bad permissions {perms_f:?}"))?;
    let offset_f = take(&mut rest).context("missing offset")?;
    let offset = u64::from_str_radix(offset_f, 16).with_context(|| format!("bad offset {offset_f:?}"))?;
    let dev_f = take(&mut rest).context("missing device")?;
    let dev = dev_f
        .split_once(':')
        .and_then(|(ma, mi)| Some((u32::from_str_radix(ma, 16).ok()?, u32::from_str_radix(mi, 16).ok()?)))
        .with_context(|| format!("bad device {dev_f:?}"))?;
    let inode_f = take(&mut rest).context("missing inode")?;
    let inode: u64 = inode_f.parse().with_context(|| format!("bad inode {inode_f:?}"))?;
    let name = rest.trim_start_matches([' ', '\t']).trim_end_matches(['\n', '\r']);
    let name: Option<Arc<str>> = (!name.is_empty()).then(|| Arc::from(name));
    if start >= end {
        bail!("empty mapping {range}");
    }
    let kind = classify(perms, inode, name.as_deref());
    Ok(Vma { start, end, perms, offset, dev, inode, name, kind })
}

/// Parses the whole of `/proc/<pid>/maps`. The kernel lists mappings in
/// ascending address order, which the snapshot diff relies on; the result is
/// sorted anyway to make that a guarantee rather than an assumption.
pub fn parse_maps(text: &str) -> Result<Vec<Vma>> {
    let mut vmas = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_maps_line(l).with_context(|| format!("in maps line {l:?}")))
        .collect::<Result<Vec<_>>>()?;
    vmas.sort_by_key(|v| v.start);
    Ok(vmas)
}

/// Parses `/proc/<pid>/smaps` into per-mapping usage numbers.
///
/// Each entry starts with a maps-style header line, followed by `Key: N kB`
/// lines and a final `VmFlags:` line.
pub fn parse_smaps(text: &str) -> Vec<VmaUsage> {
    let mut out: Vec<VmaUsage> = Vec::new();
    for line in text.lines() {
        // Header lines start with "start-end"; key lines with a word and a
        // colon. (Header lines contain colons too, in the device field.)
        if let Some((start, end)) = line.split_whitespace().next().and_then(parse_range) {
            out.push(VmaUsage { start, end, ..Default::default() });
            continue;
        }
        let Some((key, value)) = line.split_once(':') else { continue };
        let Some(cur) = out.last_mut() else { continue };
        let kb = || -> u64 { value.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) * 1024 };
        match key.trim() {
            "Rss" => cur.rss = kb(),
            "Pss" => cur.pss = kb(),
            "Swap" => cur.swap = kb(),
            "Anonymous" => cur.anonymous = kb(),
            "AnonHugePages" => cur.anon_huge = kb(),
            "Private_Clean" | "Private_Dirty" => cur.private += kb(),
            "Shared_Clean" | "Shared_Dirty" => cur.shared += kb(),
            _ => {}
        }
    }
    out
}

/// The parts of `/proc/<pid>/status` memlive uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// Process (main thread) name, at most 15 bytes.
    pub name: String,
    /// One-letter state: `R`, `S`, `D`, `T`, `Z` (zombie), `X` (dead), ...
    pub state: char,
    pub tgid: u32,
    /// Its parent's pid: 0 for the first process, and for one whose parent
    /// lies outside the pid namespace /proc belongs to.
    pub ppid: u32,
    pub counters: Counters,
    /// Bytes of hugetlbfs pages mapped.
    pub hugetlb: u64,
}

pub fn parse_status(text: &str) -> Status {
    let mut st = Status::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        let kb = || value.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) * 1024;
        match key {
            "Name" => st.name = value.to_string(),
            "State" => st.state = value.chars().next().unwrap_or('?'),
            "Tgid" => st.tgid = value.parse().unwrap_or(0),
            "PPid" => st.ppid = value.parse().unwrap_or(0),
            "VmRSS" => st.counters.rss = kb(),
            "VmHWM" => st.counters.rss_peak = kb(),
            "RssAnon" => st.counters.rss_anon = kb(),
            "RssFile" => st.counters.rss_file = kb(),
            "RssShmem" => st.counters.rss_shmem = kb(),
            "VmSwap" => st.counters.swap = kb(),
            "Threads" => st.counters.threads = value.parse().unwrap_or(0),
            "HugetlbPages" => st.hugetlb = kb(),
            _ => {}
        }
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::VmaKind;

    const MAPS: &str = "\
61bf128f8000-61bf129ec000 r--p 00000000 08:01 1786                       /usr/lib/cargo/bin/coreutils/head
61bf129ec000-61bf12c3d000 r-xp 000f4000 08:01 1786                       /usr/lib/cargo/bin/coreutils/head
61bf13a1c000-61bf13a3d000 rw-p 00000000 00:00 0                          [heap]
77752b400000-77752b600000 rw-p 00000000 00:00 0
77752b57d000-77752b581000 r--p 00000000 00:00 0                          [vvar]
7ffd61f00000-7ffd61f21000 rw-p 00000000 00:00 0                          [stack]
7f00000a0000-7f00000b0000 rw-s 00000000 00:01 4242                       /memfd:my ring (deleted)
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]
";

    #[test]
    fn parses_maps_including_spaces_in_paths() {
        let v = parse_maps(MAPS).unwrap();
        assert_eq!(v.len(), 8);
        assert_eq!(v[0].start, 0x61bf128f8000);
        assert_eq!(v[1].offset, 0xf4000);
        assert_eq!(v[1].kind, VmaKind::Code);
        assert_eq!(v[1].dev, (8, 1));
        assert_eq!(v[2].kind, VmaKind::Heap);
        assert!(v[3].name.is_none());
        assert_eq!(v[3].kind, VmaKind::Anon);
        let memfd = v.iter().find(|x| x.inode == 4242).unwrap();
        assert_eq!(memfd.display_name(), "/memfd:my ring (deleted)");
        assert_eq!(memfd.kind, VmaKind::Shared);
        assert_eq!(v.last().unwrap().kind, VmaKind::Kernel);
        // Output is sorted even though the input was not.
        assert!(v.windows(2).all(|w| w[0].start < w[1].start));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_maps_line("not a maps line").is_err());
        assert!(parse_maps_line("1000-2000 rw-p zz 00:00 0").is_err());
    }

    #[test]
    fn parses_smaps_entries() {
        let text = "\
61bf128f8000-61bf129ec000 r--p 00000000 08:01 1786                       /usr/bin/x
Size:                976 kB
Rss:                 976 kB
Pss:                 488 kB
Shared_Clean:        976 kB
Private_Dirty:         0 kB
Anonymous:             0 kB
Swap:                  0 kB
VmFlags: rd mr mw me sd
7ffd61f00000-7ffd61f21000 rw-p 00000000 00:00 0                          [stack]
Rss:                  24 kB
Private_Dirty:        24 kB
Anonymous:            24 kB
Swap:                  8 kB
";
        let u = parse_smaps(text);
        assert_eq!(u.len(), 2);
        assert_eq!((u[0].rss, u[0].pss, u[0].shared), (976 * 1024, 488 * 1024, 976 * 1024));
        assert_eq!(u[1].start, 0x7ffd61f00000);
        assert_eq!((u[1].anonymous, u[1].private, u[1].swap), (24 * 1024, 24 * 1024, 8 * 1024));
    }

    #[test]
    fn parses_status() {
        let text = "Name:\tsed\nState:\tR (running)\nTgid:\t23929\nPPid:\t23900\nVmHWM:\t    2484 kB\n\
                    VmRSS:\t    2400 kB\nRssAnon:\t     148 kB\nRssFile:\t    2336 kB\n\
                    RssShmem:\t       0 kB\nVmSwap:\t       4 kB\nThreads:\t3\n";
        let s = parse_status(text);
        assert_eq!(s.name, "sed");
        assert_eq!(s.state, 'R');
        assert_eq!(s.tgid, 23929);
        assert_eq!(s.ppid, 23900);
        assert_eq!(s.counters.rss, 2400 * 1024);
        assert_eq!(s.counters.rss_peak, 2484 * 1024);
        assert_eq!(s.counters.swap, 4096);
        assert_eq!(s.counters.threads, 3);
    }
}
