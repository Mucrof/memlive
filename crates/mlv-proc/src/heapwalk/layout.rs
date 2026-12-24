//! Where each glibc version's malloc keeps what the walker reads, and
//! which glibc a program has: its C library's version, or, for a program
//! linked statically, the layout its records fit.

use anyhow::{Context, Result, bail};
use mlv_core::vma::Vma;

use crate::heapwalk::SIZE_BITS;
use crate::heapwalk::arenas::{Arenas, struct_sized};
use crate::heapwalk::code::Code;
use crate::heapwalk::memory::Window;
use crate::mapped::{self, MappedFile};

/// Where glibc keeps what the walker reads, in one version of its malloc.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The versions of glibc with this layout, as said to users.
    pub versions: &'static str,
    /// `sizeof (heap_info)`: arena, previous heap, size, mprotected size,
    /// then (from glibc 2.35) the page size and padding.
    pub(super) heap_info: u64,
    /// Whether `heap_info` has the page size (glibc 2.35 and later).
    pub(super) heap_pagesize: bool,
    /// `sizeof (struct malloc_state)`, and where its fields are.
    pub(super) state_size: u64,
    pub(super) state_top: usize,
    pub(super) state_bins: usize,
    pub(super) state_next: usize,
    /// Where the fast bins are (glibc before 2.43).
    pub(super) state_fastbins: Option<usize>,
    /// The thread's cache structure: a counter of two bytes for each list, then
    /// the list heads, in a chunk of `tcache_struct_chunk` bytes.
    pub(super) tcache_bins: usize,
    pub(super) tcache_entries: usize,
    pub(super) tcache_struct_bytes: usize,
    pub(super) tcache_struct_chunk: u64,
    /// The counters say how many more blocks each list takes (glibc 2.42 and
    /// later), not how many it holds.
    pub(super) counts_free_slots: bool,
    /// List links are masked (glibc 2.32 and later).
    pub(super) safe_linking: bool,
    /// The key that marks a cached chunk is the address of its thread's
    /// cache structure (glibc 2.29 to 2.33), not one random value.
    pub(super) key_is_struct: bool,
    /// `struct malloc_par`, the variable `mp_`: its size, and where its four
    /// `int`s start (`n_mmaps`, `n_mmaps_max`, `max_n_mmaps`,
    /// `no_dyn_threshold`). The fields after them follow 8-aligned:
    /// `mmapped_mem`, `max_mmapped_mem`, `sbrk_base`, then the caches'
    /// settings. Before them, glibc 2.35 added the sizes of huge pages
    /// (`thp_pagesize` 20 bytes before the ints) and 2.43 the mode of
    /// transparent huge pages.
    pub(super) par_size: usize,
    pub(super) par_ints: usize,
}

/// glibc 2.43 and 2.44: no fast bins, 76 cache bins (64 of one size each, 12
/// for larger chunks up to 4 MiB). They only differ in the last field of `mp_`,
/// `tcache_unsorted_limit`, which 2.44 no longer has. The walker does not read it,
/// so the size here is 2.44's.
pub(super) const GLIBC_2_43: Layout = Layout {
    versions: "2.43 or 2.44",
    heap_info: 0x30,
    heap_pagesize: true,
    state_size: 2112,
    state_top: 8,
    state_bins: 24,
    state_next: 2072,
    state_fastbins: None,
    tcache_bins: 76,
    tcache_entries: 152,
    tcache_struct_bytes: 760,
    tcache_struct_chunk: 0x300,
    counts_free_slots: true,
    safe_linking: true,
    key_is_struct: false,
    par_size: 136,
    par_ints: 68,
};

/// glibc 2.35 to 2.41: ten fast bins before the top chunk, 64 cache bins,
/// a random key (checked on 2.35, 2.39 and 2.41).
pub(super) const GLIBC_2_35: Layout = Layout {
    versions: "2.35 to 2.41",
    heap_info: 0x30,
    heap_pagesize: true,
    state_size: 2200,
    state_top: 96,
    state_bins: 112,
    state_next: 2160,
    state_fastbins: Some(16),
    tcache_bins: 64,
    tcache_entries: 128,
    tcache_struct_bytes: 640,
    tcache_struct_chunk: 0x290,
    counts_free_slots: false,
    safe_linking: true,
    key_is_struct: false,
    par_size: 136,
    par_ints: 60,
};

/// glibc 2.42: the older arena, with its fast bins, and 2.43's cache of 76
/// bins (checked on Fedora 43).
const GLIBC_2_42: Layout = Layout {
    versions: "2.42",
    tcache_bins: GLIBC_2_43.tcache_bins,
    tcache_entries: GLIBC_2_43.tcache_entries,
    tcache_struct_bytes: GLIBC_2_43.tcache_struct_bytes,
    tcache_struct_chunk: GLIBC_2_43.tcache_struct_chunk,
    counts_free_slots: true,
    ..GLIBC_2_35
};

/// glibc 2.30 to 2.34: a `heap_info` without the page size, `mp_` without
/// the huge page fields (checked on 2.31). Safe-linking came with 2.32 and
/// the random key with 2.34; the values here are 2.34's.
pub(super) const GLIBC_2_30: Layout = Layout {
    versions: "2.30 to 2.34",
    heap_info: 0x20,
    heap_pagesize: false,
    par_size: 112,
    par_ints: 40,
    ..GLIBC_2_35
};

/// The layouts a program linked statically may have, newest first: such a
/// program does not say which glibc it carries.
const STATIC_LAYOUTS: [Layout; 4] = [GLIBC_2_43, GLIBC_2_42, GLIBC_2_35, GLIBC_2_30];

/// The layout of glibc `version`'s malloc, if the walker knows it: 2.30 to
/// 2.44. 2.32 to 2.34 differ from their neighbours only in fields known
/// from the source (the size of `heap_info`, safe-linking from 2.32, the
/// random key from 2.34); 2.42 has the older arena, with its fast bins,
/// and 2.43's cache of 76 bins (checked on Fedora 43).
pub fn layout_for(version: &str) -> Option<Layout> {
    let (major, minor) = version.split_once('.')?;
    let minor: u32 = minor.split('.').next()?.parse().ok()?;
    if major != "2" {
        return None;
    }
    match minor {
        43 | 44 => Some(GLIBC_2_43),
        42 => Some(GLIBC_2_42),
        35..=41 => Some(GLIBC_2_35),
        30..=34 => Some(Layout { safe_linking: minor >= 32, key_is_struct: minor < 34, ..GLIBC_2_30 }),
        _ => None,
    }
}

/// The versions of glibc whose layout the walker knows, as said to users.
pub const GLIBC: &str = "2.30 to 2.44";

/// glibc's malloc in a program: the file whose data holds its state, and
/// the layouts it may have.
#[derive(Clone, Debug)]
pub struct Glibc {
    /// The file whose writable data holds malloc's state, as the program's
    /// memory map names it: the C library, or the program itself when it
    /// is linked statically.
    pub file: String,
    /// The version the C library says it is. A program linked statically
    /// does not carry glibc's version: each layout the walker knows is
    /// tried, and the one its records fit is taken. So it is for a C library
    /// that could not be read.
    pub version: Option<String>,
    is_static: bool,
    pub(super) layouts: Vec<Layout>,
    /// Where the program has malloc's code.
    pub(super) code: Code,
}

impl Glibc {
    /// A C library of a known layout (tests and tools).
    pub fn with_layout(file: &str, layout: Layout) -> Glibc {
        Glibc { layouts: vec![layout], ..Glibc::of_unknown_version(file) }
    }

    /// A program linked statically with glibc, whose layout is not known.
    pub fn statically_linked(file: &str) -> Glibc {
        let layouts = STATIC_LAYOUTS.to_vec();
        Glibc { file: file.to_string(), version: None, is_static: true, layouts, code: Code::default() }
    }

    /// A shared C library whose version is not known, since its file could
    /// not be read.
    pub fn of_unknown_version(file: &str) -> Glibc {
        Glibc { is_static: false, ..Glibc::statically_linked(file) }
    }

    /// The C library `name`, whose file holds `contents`, if it is a glibc
    /// the walker knows.
    pub(crate) fn of_library(name: &str, contents: &[u8]) -> Result<Glibc> {
        let Some(v) = glibc_version(contents) else { bail!("{name} does not say which glibc it is") };
        match layout_for(&v) {
            Some(layout) => Ok(Glibc { version: Some(v), ..Glibc::with_layout(name, layout) }),
            None => bail!("memlive can walk the heap of glibc {GLIBC}, but this program uses glibc {v}"),
        }
    }

    /// The program `name` that maps no C library, whose file is `file`, if
    /// it carries glibc's malloc.
    pub(crate) fn of_program(name: &str, file: &MappedFile) -> Result<Glibc> {
        let mut at = 0;
        // Up to the size it had when it was opened, should it grow.
        let read = |buf: &mut [u8]| {
            let left = file.size().saturating_sub(at).min(buf.len() as u64) as usize;
            let n = file.read_at(at, &mut buf[..left])?;
            at += n as u64;
            Ok(n)
        };
        if !holds(read, MALLOC_MESSAGE).with_context(|| format!("cannot read {name}"))? {
            bail!("memlive can only walk the heap of glibc's malloc, but this program is statically linked without it");
        }
        Ok(Glibc::statically_linked(name))
    }

    /// Whether glibc is linked into the program itself.
    pub(super) fn is_static(&self) -> bool {
        self.is_static
    }

    /// Whether the version is not known, so that its layout is the one the
    /// records in the program's memory fit best.
    pub(super) fn is_guessed(&self) -> bool {
        self.layouts.len() > 1
    }
}

/// Why a program that uses musl's C library cannot be walked.
pub(crate) fn uses_musl(name: &str) -> String {
    format!("memlive can only walk the heap of glibc's malloc, but this program uses musl ({name})")
}

/// Why a program that maps a dynamic loader but no C library known cannot be
/// walked.
pub(crate) const OTHER_C_LIBRARY: &str =
    "memlive can only walk the heap of glibc's malloc, but this program does not use glibc";

/// How well the records of a program linked statically fit layout `l`
/// (its arenas were found with it): 2 for finding malloc's parameters, 1
/// more when the main arena's first chunk is a thread's cache structure of
/// the layout's size (malloc makes the cache of the thread that calls it
/// first before anything else), or of no layout's size.
pub(super) fn fit(w: &mut Window, l: &Layout, arenas: &Arenas) -> u32 {
    let mut fit = 0;
    if arenas.par.is_some() {
        fit += 2;
    }
    let first = arenas.par.filter(|p| p.sbrk_base != 0).and_then(|p| p.sbrk_base.checked_next_multiple_of(16));
    match first.and_then(|c| c.checked_add(8)).and_then(|h| w.u64(h)).map(|f| f & !SIZE_BITS) {
        Some(size) if struct_sized(size, l) => fit += 1,
        Some(size) if STATIC_LAYOUTS.iter().any(|o| struct_sized(size, o)) => {}
        _ => fit += 1,
    }
    fit
}

/// The best fit: malloc's parameters and a cache of the layout's size.
pub(super) const FIT_ALL: u32 = 3;

/// The glibc version of a C library file, from the banner it carries
/// ("... release version 2.43.").
pub fn glibc_version(file: &[u8]) -> Option<String> {
    const NEEDLE: &[u8] = b"release version ";
    let at = file.windows(NEEDLE.len()).position(|w| w == NEEDLE)? + NEEDLE.len();
    let v: String =
        file[at..].iter().take(16).take_while(|c| c.is_ascii_digit() || **c == b'.').map(|&c| c as char).collect();
    Some(v.trim_end_matches('.').to_string()).filter(|v| !v.is_empty())
}

/// A message of glibc's malloc, there since glibc 2.29, which every program
/// that links glibc's malloc statically carries.
const MALLOC_MESSAGE: &[u8] = b"malloc(): corrupted top size";

/// Whether `needle` is in what `read` gives, a piece at a time.
fn holds(mut read: impl FnMut(&mut [u8]) -> std::io::Result<usize>, needle: &[u8]) -> std::io::Result<bool> {
    let mut buf = vec![0u8; 1 << 20];
    let mut kept = 0;
    loop {
        let n = read(&mut buf[kept..])?;
        if n == 0 {
            return Ok(false);
        }
        let len = kept + n;
        if buf[..len].windows(needle.len()).any(|w| w == needle) {
            return Ok(true);
        }
        // Keep the end, where the needle may begin.
        kept = (needle.len() - 1).min(len);
        buf.copy_within(len - kept..len, 0);
    }
}

/// How `pid`'s malloc can be walked: its C library is a glibc this walker
/// knows, or it is linked statically with glibc's malloc. The C library is
/// read as the very file the program maps (in a container, its own), through
/// `crate::mapped`.
pub fn check_glibc(pid: u32, maps: &[Vma]) -> Result<Glibc> {
    // Read again as bytes: a path need not be UTF-8.
    let files = mapped::read(pid).with_context(|| format!("cannot read the mappings of process {pid}"))?;
    if let Some(m) = files.iter().find(|m| m.is_file() && mapped::is_libc(m.file_name())) {
        let libc = m.name();
        if mapped::is_musl(m.file_name()) {
            bail!(uses_musl(&libc));
        }
        let (file, contents) = mapped::open(pid, m, mapped::MAX_FILE_BYTES)
            .and_then(|f| f.read().map(|contents| (f, contents)))
            .with_context(|| format!("cannot read {libc}, the program's C library"))?;
        let glibc = Glibc::of_library(&libc, &contents)?;
        return Ok(Glibc { code: Code::of(&file, &libc, maps), ..glibc });
    }
    // No shared C library: a program linked statically carries glibc's
    // malloc itself (a dynamic loader mapped means another C library).
    let loader = maps
        .iter()
        .filter_map(|v| v.name.as_deref())
        .any(|n| n.rsplit('/').next().is_some_and(|f| f.starts_with("ld-")));
    if loader {
        bail!(OTHER_C_LIBRARY);
    }
    let exe = mapped::open_exe(pid, mapped::MAX_FILE_BYTES)
        .with_context(|| format!("cannot read the executable of process {pid}"))?;
    let inode = exe.id().1;
    let name = maps
        .iter()
        .find(|v| v.inode == inode && v.name.is_some())
        .and_then(|v| v.name.as_deref())
        .context("the program's own file is not in its memory map")?;
    let glibc = Glibc::of_program(name, &exe)?;
    Ok(Glibc { code: Code::of(&exe, name, maps), ..glibc })
}
