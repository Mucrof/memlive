//! The collector side of the preload agent.
//!
//! For `memlive run`, the program loads the agent library (crate `mlv-agent`,
//! embedded in memlive at build time) through LD_PRELOAD, from a copy that
//! memlive keeps on disk (module `library`). memlive creates a memory file for
//! the rings that the agent writes its records into (layout in
//! `mlv_ebpf_common::agent`). The program inherits a descriptor of it, and an
//! environment variable tells the agent where to find it
//! ([`Place`]).
//!
//! A reader thread here empties the rings every millisecond or so and turns
//! the records into the same events the eBPF programs produce (allocations,
//! and, when eBPF does not trace them, the program's calls that change its
//! address space), so that everything downstream (model, recording,
//! interface) is shared. It
//! also hands rings of exited threads back to the pool, answers the agent's
//! request to reset everything when the program executes another one, and
//! reports what the agent costs the program.

use std::collections::HashSet;
use std::ffi::{CStr, OsString};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mlv_core::heap::FastMap;
use mlv_core::leaks::ExitScan;
use mlv_core::ledger::STORED_POINTERS;
use mlv_core::units::counted;
use mlv_core::{Body, Collector, Event, Layer, Layers, Loss, Message, Source};
use mlv_ebpf_common::agent::{
    ASAN_OPTION, CONFINED_BYTES, DETACHED, ENV, EXIT_READY, FLAG_DROP_WHEN_FULL, FLAG_FOLLOW_FORKS, FLAG_FREE_STACKS,
    FLAG_TRACE_MAPPINGS, FLAG_UNWIND, HEADER_BYTES, Header, Layout, LibraryFile, MAGIC, MAX_FRAMES, Place,
    RECORD_HEADER_BYTES, RING_BROKEN, RING_FREE, RING_RETIRED, RecordHeader, RingHeader, SILENT, SILENT_NS, VERSION,
};
use mlv_ebpf_common::{Record, kind};
use mlv_proc::inject::{Arg, Thread, copy_fd};
use mlv_proc::limits;
use mlv_proc::mapped;
use mlv_proc::poller::AgentPresence;
use mlv_proc::stand_in::StandIn;
use mlv_proc::stored::{self, Stored};

use crate::FileId;
use crate::grace::Grace;
use crate::keeper::{Keeper, Places};
use crate::python::Codes;
use crate::symbols::{Identity, Reading, Symbols};
use crate::times::Times;
use crate::translate::{Translator, glibc_usable_size};

/// The most frames of a call stack the agent keeps (see
/// [`AgentConfig::max_frames`]).
pub use mlv_ebpf_common::agent::MOST_FRAMES;

/// The agent library (empty when it could not be built).
static LIBRARY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/libmlv_agent.so"));

/// Whether this build contains the agent.
pub fn built_in() -> bool {
    !LIBRARY.is_empty()
}

fn check_built_in() -> Result<()> {
    if built_in() { Ok(()) } else { bail!("this memlive was built without the agent") }
}

#[derive(Clone, Debug)]
pub struct AgentConfig {
    /// Threads that can have a ring of their own at the same time; the
    /// others share the fallback ring.
    pub slots: u32,
    /// How many of those rings, the first ones a program's threads claim,
    /// hold `ring_bytes`; the others hold `small_ring_bytes`.
    pub large_rings: u32,
    /// Bytes per large thread ring (a power of two).
    pub ring_bytes: u32,
    /// Bytes per thread ring after the large ones (a power of two).
    pub small_ring_bytes: u32,
    /// Bytes of the shared fallback ring (a power of two).
    pub fallback_bytes: u32,
    /// Frames of each call stack kept, at most [`MOST_FRAMES`]. The agent
    /// walks one frame more, so that a stack that goes deeper is told apart:
    /// it is cut and marked so.
    pub max_frames: u32,
    /// One call in this many has its cost measured.
    pub sample_every: u32,
    /// When a ring is full, drop records (counted) instead of making the
    /// thread wait.
    pub drop_when_full: bool,
    /// Walk stacks with the call frame information of the code on them,
    /// which also sees through code built without frame pointers (see
    /// [`FLAG_UNWIND`]); otherwise by frame pointers alone.
    pub unwind: bool,
    /// Record the call stack of every free too (see [`FLAG_FREE_STACKS`]).
    pub free_stacks: bool,
    /// Hold each program at its exit while its memory is copied, for the leak
    /// scan there (see the module `keeper`). Off unless asked for: a thread of
    /// this process then stops the program, and a wait for the program by
    /// another returns such a stop as it does the exit, unless it holds
    /// [`mlv_proc::stop::WAIT_LOCK`].
    pub exit_scan: bool,
    /// Give a program that memlive starts a descriptor of the agent's library,
    /// because it cannot open the one on disk (see [`library_on_disk`]).
    pub library_inherited: bool,
    /// The user as whom memlive starts the program, if not as its own.
    pub user: Option<mlv_proc::launch::Identity>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        AgentConfig {
            // A ring for each of thousands of threads, none of which then
            // waits for another, as the fallback ring's lock makes them do.
            // The memory file's pages are made only as threads write them.
            slots: 4096,
            large_rings: 128,
            ring_bytes: 1 << 20,
            small_ring_bytes: 64 << 10,
            fallback_bytes: 4 << 20,
            max_frames: 16,
            sample_every: 64,
            drop_when_full: false,
            // Exact whether or not the program keeps frame pointers.
            unwind: true,
            // They cost 7 to 12% of the agent.
            free_stacks: true,
            exit_scan: false,
            library_inherited: false,
            user: None,
        }
    }
}

impl AgentConfig {
    /// With smaller rings, if the program can have only `room` more bytes. They
    /// are the program's memory, and those that its threads have written once stay
    /// so. The large rings together take an eighth of it at most, and all the
    /// others a quarter.
    fn within(&self, room: u64) -> AgentConfig {
        let part = |of: u64, most: u32, least: u32| {
            let bytes = (room / of).clamp(least.min(most).into(), most.into());
            // The power of two up to there.
            1 << bytes.max(1).ilog2()
        };
        AgentConfig {
            ring_bytes: part(1 << 10, self.ring_bytes, 16 << 10),
            small_ring_bytes: part(1 << 14, self.small_ring_bytes, 4 << 10),
            fallback_bytes: part(1 << 8, self.fallback_bytes, 16 << 10),
            ..self.clone()
        }
    }
}

/// The shared memory, mapped into memlive. The program can write all of it:
/// what memlive reads there never sizes or places a copy, whose bounds come
/// from memlive's own configuration, kept here.
pub(crate) struct Shared {
    ptr: *mut u8,
    len: usize,
    layout: Layout,
    /// Frames of each call stack kept (see [`AgentConfig::max_frames`]).
    cap: u32,
    /// When the memory was made, in clock ticks since boot: a process the
    /// agent reports as forked or started since started after it.
    made: u64,
    /// The same, by memlive's clock: every record is newer.
    made_ns: u64,
    /// The memory's file, and where the programs find it.
    place: Place,
}

// SAFETY: the memory is only accessed through atomics (control fields) or
// by the single reader thread (ring data), as the protocol prescribes.
unsafe impl Send for Shared {}
unsafe impl Sync for Shared {}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").field("len", &self.len).finish_non_exhaustive()
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        // SAFETY: the mapping was created with this pointer and length.
        unsafe { libc::munmap(self.ptr.cast(), self.len) };
    }
}

impl Shared {
    pub(crate) fn header(&self) -> &Header {
        // SAFETY: the mapping starts with an initialized header.
        unsafe { &*(self.ptr as *const Header) }
    }

    /// Per-thread rings; the fallback ring is ring `slots`.
    fn slots(&self) -> u32 {
        self.layout.slots
    }

    /// Whether the kernel says that process `pid`, which is none of memlive's own, has
    /// this memory. A forked child has it mapped, as its parent has. A program that it
    /// executes gets the descriptor first, and then maps it.
    fn is_shared_with(&self, pid: u32) -> bool {
        let Place { dev, ino, inherited, pid: holder, .. } = self.place;
        if [std::process::id(), holder as u32].contains(&pid) {
            return false;
        }
        let file = FileId { dev: (libc::major(dev), libc::minor(dev)), inode: ino };
        FileId::of(&format!("/proc/{pid}/fd/{inherited}")) == Some(file)
            || mapped::read(pid).is_ok_and(|maps| maps.iter().any(|m| (m.dev, m.inode) == (file.dev, file.inode)))
    }

    /// Ring `i`; the fallback ring is `i == slots`.
    fn ring(&self, i: u32) -> &RingHeader {
        assert!(i <= self.slots(), "a ring of the memory file");
        // SAFETY: i <= slots, so the ring header lies inside the mapping.
        unsafe { &*(self.ptr.add(Layout::header(i)) as *const RingHeader) }
    }

    /// The size of ring `i`'s data (the fallback ring is `i == slots`).
    fn size(&self, i: u32) -> u64 {
        self.layout.size(i) as u64
    }

    /// Copies `out.len()` bytes from ring `i` at position `pos`, wrapping
    /// around its end.
    fn read(&self, i: u32, pos: u64, out: &mut [u8]) {
        let size = self.size(i);
        let at = (pos & (size - 1)) as usize;
        let first = out.len().min(size as usize - at);
        assert!(i <= self.slots() && out.len() <= size as usize, "a read inside a ring");
        // SAFETY: both pieces lie inside ring i's data (its size is a power
        // of two of at least MIN_RING_BYTES, more than a record); the writer
        // does not touch bytes between tail and head.
        unsafe {
            let data = self.ptr.add(self.layout.data(i));
            std::ptr::copy_nonoverlapping(data.add(at), out.as_mut_ptr(), first);
            // Most reads do not wrap: no call for an empty piece.
            if first < out.len() {
                std::ptr::copy_nonoverlapping(data, out.as_mut_ptr().add(first), out.len() - first);
            }
        }
    }
}

/// The smallest ring: a power of two that holds several of the largest
/// records.
const MIN_RING_BYTES: u32 = 1024;

fn memfd(name: &CStr) -> Result<OwnedFd> {
    // SAFETY: valid name; the result is checked.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("cannot create a memory file");
    }
    // SAFETY: a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Checks that `fd` is an empty memory file that can still be sealed:
/// what `memfd_create` with `MFD_ALLOW_SEALING` makes. On attach, the
/// program makes the memory files and memlive copies its descriptors, which
/// could be anything by then: a file of the host, a pipe that would hang a
/// write, one already sized.
fn check_empty_memfd(fd: &OwnedFd, what: &str) -> Result<()> {
    // SAFETY: plain calls on a descriptor we own; results checked.
    let (st, seals) = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd.as_raw_fd(), &mut st) != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| format!("cannot check {what}"));
        }
        (st, libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS))
    };
    if st.st_mode & libc::S_IFMT != libc::S_IFREG || seals < 0 {
        bail!("{what} is not a memory file");
    }
    if seals != 0 || st.st_size != 0 {
        bail!("{what} is not an empty memory file that can be sealed (size {}, seals {seals:#x})", st.st_size);
    }
    Ok(())
}

/// Seals memory file `fd`, of `len` bytes, against shrinking and growing,
/// and against more seals: the program holds a descriptor of it, and a file
/// shrunk under memlive's mapping would kill memlive with SIGBUS at its next
/// read there. Returns what the kernel says of the file.
fn seal(fd: &OwnedFd, len: u64, what: &str) -> Result<libc::stat> {
    let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: a plain call on a descriptor we own; the result is checked.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("cannot seal {what}"));
    }
    // Sized as it is now for good: check that this is `len`, which
    // another of the program's threads could have changed before.
    match stat(fd) {
        Ok(st) if st.st_size as u64 == len => Ok(st),
        _ => bail!("{what} changed size while memlive prepared it"),
    }
}

/// What the kernel says of the file behind `fd`, as it says it to the agent.
fn stat(fd: &OwnedFd) -> std::io::Result<libc::stat> {
    // SAFETY: stat is plain data, which fstat fills.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a descriptor that we own, and a valid out-parameter.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

/// The agent, prepared for a program that is about to start, or loaded
/// into one that runs (see [`Agent::inject`]).
pub struct Agent {
    rings: OwnedFd,
    /// Where the program finds them.
    place: Place,
    library: Library,
    /// See [`Library::copied`].
    library_copy: Option<OwnedFd>,
    shared: Arc<Shared>,
    injected: Option<Injected>,
    /// See [`AgentConfig::exit_scan`].
    exit_scan: bool,
    /// The program, pinned when collection started (see [`Agent::with_pin`]).
    pin: Option<Arc<mlv_proc::target::Pin>>,
    /// See [`AgentConfig::user`].
    user: Option<u32>,
    /// Where the programs of that user find the files.
    stand_in: Option<StandIn>,
}

/// A thread of the program is stopping the agent there, for a memlive that is
/// gone. It takes milliseconds.
#[derive(Debug)]
struct StillStopping;

impl std::fmt::Display for StillStopping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the program is still stopping the agent of an earlier memlive (try again in a moment)")
    }
}

impl std::error::Error for StillStopping {}

/// How long memlive waits for that, on a busy machine.
const STOPS_WITHIN: Duration = Duration::from_secs(2);

/// The agent's library on disk, or the one that MEMLIVE_AGENT_LIBRARY names, for
/// working on the agent. A program that memlive starts loads this file. If a profile
/// of AppArmor keeps it from that, [`AgentConfig::library_inherited`] helps.
pub fn library_on_disk() -> Option<PathBuf> {
    if !built_in() {
        return None;
    }
    let named = std::env::var_os("MEMLIVE_AGENT_LIBRARY").filter(|p| !p.is_empty());
    named.and_then(|p| std::path::absolute(p).ok()).or_else(|| crate::library::path(LIBRARY))
}

/// Where the program finds the agent's library, and memlive's descriptor of it.
enum Library {
    /// On disk (module `library`).
    At(PathBuf, OwnedFd),
    /// In a memory file, of which the program has a descriptor by this number.
    Inherited(OwnedFd, RawFd),
}

impl Library {
    /// See [`library_on_disk`].
    fn on_disk() -> Option<Library> {
        let path = library_on_disk()?;
        let file = std::fs::File::open(&path).ok()?;
        Some(Library::At(path, file.into()))
    }

    /// Writes the library into the empty memory file `file`, which the program
    /// has under `number`.
    fn in_memory(file: OwnedFd, number: RawFd) -> Result<Library> {
        check_empty_memfd(&file, "the memory file for the agent's library")?;
        std::fs::File::from(file.try_clone()?)
            .write_all(LIBRARY)
            .map_err(|e| not_made(e, LIBRARY.len()))
            .context("cannot write the agent library")?;
        seal(&file, LIBRARY.len() as u64, "the agent's library")?;
        Ok(Library::Inherited(file, number))
    }

    /// The path by which the program opens it.
    fn path(&self) -> PathBuf {
        match self {
            Library::At(path, _) => path.clone(),
            Library::Inherited(_, number) => format!("/proc/self/fd/{number}").into(),
        }
    }

    fn file(&self) -> &OwnedFd {
        let (Library::At(_, file) | Library::Inherited(file, _)) = self;
        file
    }

    /// The library on disk once more in memory, for programs that a profile of
    /// AppArmor keeps from the file.
    fn copied(&self) -> Option<OwnedFd> {
        let Library::At(path, _) = self else { return None };
        let library = std::fs::read(path).ok()?;
        let copy = memfd(c"libmlv_agent.so").ok()?;
        std::fs::File::from(copy.try_clone().ok()?).write_all(&library).ok()?;
        seal(&copy, library.len() as u64, "the copy of the agent's library").ok()?;
        Some(copy)
    }
}

/// The directory where the kernel lists the profiles of AppArmor.
const APPARMOR_PROFILES: &str = "/sys/kernel/security/apparmor/policy/profiles";

/// The profiles in the directory `list` that confine their programs, as the agent
/// gets them ([`Header::confined`]). An entry there is the profile's name and a
/// number: `lsblk.53`. Many profiles only give their programs a name, and let them do
/// everything.
fn confining_profiles(list: &Path) -> Vec<u8> {
    let mut names = Vec::new();
    for profile in std::fs::read_dir(list).into_iter().flatten().flatten() {
        let entry = profile.file_name();
        let Some(number) = entry.as_bytes().iter().rposition(|c| *c == b'.') else { continue };
        if std::fs::read(profile.path().join("mode")).is_ok_and(|mode| mode.trim_ascii() == b"unconfined") {
            continue;
        }
        names.extend_from_slice(&entry.as_bytes()[..number]);
        names.push(0);
    }
    names
}

/// What the agent is told of the file `fd` with its library.
fn described(fd: &OwnedFd) -> Result<LibraryFile> {
    let st = stat(fd).context("cannot look at the file of the agent's library")?;
    Ok(LibraryFile { dev: st.st_dev, ino: st.st_ino, fd: fd.as_raw_fd(), _pad: 0 })
}

/// The version of glibc that `library` needs: 34 for 2.34.
fn glibc_needed(library: &[u8]) -> Option<u32> {
    use object::Endianness;
    use object::elf::FileHeader64;
    use object::read::elf::FileHeader;

    let header = FileHeader64::<Endianness>::parse(library).ok()?;
    let endian = header.endian().ok()?;
    let sections = header.sections(endian, library).ok()?;
    let (mut files, strings) = sections.gnu_verneed(endian, library).ok()??;
    let strings = sections.strings(endian, library, strings).ok()?;
    let mut newest = None;
    while let Some((_, mut versions)) = files.next().ok()? {
        while let Some(version) = versions.next().ok()? {
            let version = version.name(endian, strings).ok()?.strip_prefix(b"GLIBC_2.");
            newest = newest.max(version.and_then(|v| str::from_utf8(v).ok()?.parse().ok()));
        }
    }
    newest
}

/// An agent loaded into a running program: what detaching it calls there.
struct Injected {
    pid: u32,
    /// The address of `memlive_agent_detach` in the program.
    detach: u64,
    /// The program's code that a thread is prepared for calls with.
    code: mlv_proc::inject::Code,
}

/// Why one of the agent's memory files could not be made: they are files to the
/// limit of the size of files too. The larger one takes `len` bytes.
fn not_made(e: std::io::Error, len: usize) -> anyhow::Error {
    if e.raw_os_error() != Some(libc::EFBIG) {
        return e.into();
    }
    anyhow::anyhow!(
        "the size limit for files (ulimit -f) is too low. The agent needs a file in memory of {} MiB",
        len.div_ceil(1 << 20)
    )
}

impl Agent {
    pub fn create(cfg: &AgentConfig) -> Result<Agent> {
        check_built_in()?;
        // The program will have memlive's own limits.
        let cfg = &cfg.within(limits::room(std::process::id()));
        let [inherited, number] = mlv_proc::launch::high_numbers();
        let on_disk = if cfg.library_inherited { None } else { Library::on_disk() };
        let library = match on_disk {
            Some(library) => library,
            None => Library::in_memory(memfd(c"libmlv_agent.so")?, number)?,
        };
        Agent::with_rings(cfg, memfd(c"memlive-agent-rings")?, inherited, library)
    }

    /// As [`Agent::create`], with the memory file for the rings made elsewhere:
    /// by the program the agent is loaded into (see [`Agent::inject`]), which has
    /// it under the number `inherited`.
    fn with_rings(cfg: &AgentConfig, rings: OwnedFd, inherited: RawFd, library: Library) -> Result<Agent> {
        let sizes = [cfg.ring_bytes, cfg.small_ring_bytes, cfg.fallback_bytes];
        if sizes.iter().any(|&b| !b.is_power_of_two() || b < MIN_RING_BYTES) {
            bail!("ring sizes must be powers of two of {MIN_RING_BYTES} bytes or more");
        }
        let layout = Layout {
            slots: cfg.slots,
            large_rings: cfg.large_rings,
            ring_bytes: cfg.ring_bytes,
            small_ring_bytes: cfg.small_ring_bytes,
            fallback_bytes: cfg.fallback_bytes,
        };
        check_empty_memfd(&rings, "the memory file for the agent's rings")?;
        let len = layout.total_bytes();
        // SAFETY: plain calls on our own descriptor; results are checked.
        if unsafe { libc::ftruncate(rings.as_raw_fd(), len as libc::off_t) } != 0 {
            return Err(not_made(std::io::Error::last_os_error(), len))
                .context("cannot set the size of the agent's rings");
        }
        let file = seal(&rings, len as u64, "the agent's rings")?;
        let code = described(library.file())?;
        let confining = confining_profiles(Path::new(APPARMOR_PROFILES));
        let library_copy = if confining.is_empty() { None } else { library.copied() };
        let code_copy = match (&library, &library_copy) {
            (Library::Inherited(..), _) => code,
            (Library::At(..), Some(copy)) => described(copy)?,
            (Library::At(..), None) => LibraryFile::default(),
        };
        // If it cannot be started, a program still finds the rings if it has a descriptor
        // of them, or its parent has.
        let stand_in = cfg.user.as_ref().and_then(|user| {
            let files = [&rings, library.file()].into_iter().chain(&library_copy);
            StandIn::start(user, files.map(AsRawFd::as_raw_fd).collect()).ok()
        });
        let place = Place {
            dev: file.st_dev,
            ino: file.st_ino,
            inherited,
            pid: stand_in.as_ref().map_or_else(std::process::id, StandIn::pid) as i32,
            fd: rings.as_raw_fd(),
        };
        // SAFETY: a plain call on our own descriptor; the result is checked.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                rings.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error()).context("cannot map the agent's rings");
        }
        // Left out of memlive's core dumps, as the program's mapping is out
        // of the program's: a dump reads every page of the file, and so
        // makes each one it reads.
        // SAFETY: advice on the mapping just made; it changes no contents.
        unsafe { libc::madvise(ptr, len, libc::MADV_DONTDUMP) };
        let shared = Shared {
            ptr: ptr.cast(),
            len,
            layout,
            cap: cfg.max_frames.min(MOST_FRAMES as u32),
            made: boot_ticks(),
            made_ns: mlv_proc::clock::monotonic_ns(),
            place,
        };
        // SAFETY: the file is new, zero-filled and at least a header long;
        // nobody else maps it yet.
        unsafe {
            let h = &mut *(shared.ptr as *mut Header);
            h.magic = MAGIC;
            h.version = VERSION;
            h.slots = layout.slots;
            h.large_rings = layout.large_rings;
            h.ring_bytes = layout.ring_bytes;
            h.small_ring_bytes = layout.small_ring_bytes;
            h.fallback_bytes = layout.fallback_bytes;
            h.flags = if cfg.drop_when_full { FLAG_DROP_WHEN_FULL } else { 0 }
                | if cfg.unwind { FLAG_UNWIND } else { 0 }
                | if cfg.free_stacks { FLAG_FREE_STACKS } else { 0 };
            // One frame more than is kept: a stack that has it went deeper.
            h.max_frames = shared.cap + 1;
            h.sample_every = cfg.sample_every.max(1);
            (h.library, h.library_copy) = (code, code_copy);
            h.library_glibc = glibc_needed(LIBRARY).unwrap_or(u32::MAX);
            h.confined_len = match confining.len() {
                len @ 0..=CONFINED_BYTES => {
                    h.confined[..len].copy_from_slice(&confining);
                    len as u32
                }
                _ => u32::MAX,
            };
        }
        const _: () = assert!(HEADER_BYTES >= size_of::<Header>());
        let exit_scan = cfg.exit_scan;
        let shared = Arc::new(shared);
        let user = cfg.user.as_ref().map(|user| user.uid);
        Ok(Agent { rings, place, library, library_copy, shared, injected: None, exit_scan, pin: None, user, stand_in })
    }

    /// Loads the agent into running process `pid`, as root: one of its threads,
    /// stopped at a safe point (see `mlv_proc::inject`), makes a memory file,
    /// whose descriptor memlive copies to lay the rings out in it; then opens the
    /// library and calls its entry point, which points the program's global offset
    /// tables at it. The rings are read with [`Agent::start`] as for a launched
    /// program; dropping the reader detaches the agent.
    ///
    /// Each call into the program returns into a parking stub, which gives
    /// the thread back to the program, its own state put back, even if
    /// memlive dies mid-injection. A program any thread of which runs under a
    /// seccomp filter is refused, whoever asks, since the filter could kill it
    /// at a system call the injection or the agent makes (see
    /// [`seccomp_blocker`]); so is a program stopped by job control, left
    /// stopped. The threads are stopped from a thread of memlive's own, made
    /// for the load, which lets go of every one as it ends (see
    /// `mlv_proc::inject`).
    pub fn inject(pid: u32, cfg: &AgentConfig) -> Result<Agent> {
        let from = Instant::now();
        loop {
            let agent = mlv_proc::inject::on_tracer_thread(|| Agent::load_into(pid, cfg))?;
            let stopping = agent.as_ref().is_err_and(|e| e.is::<StillStopping>());
            if !stopping || from.elapsed() > STOPS_WITHIN {
                return agent;
            }
            // The thread that stops it goes on now.
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Loads the agent into running process `pid` (see [`Agent::inject`]),
    /// on the thread made for it.
    fn load_into(pid: u32, cfg: &AgentConfig) -> Result<Agent> {
        check_built_in()?;
        let cfg = &cfg.within(limits::room(pid).min(limits::room(std::process::id())));
        if defines_malloc(pid) {
            bail!("{OWN_MALLOC}");
        }
        if let Some(why) = seccomp_blocker(pid) {
            bail!("{why}{SECCOMP_REFUSED}");
        }
        let c = ProgramLibrary::find(pid, "libc.so").context("cannot find the program's C library")?;
        let need = |name: &str| c.symbol(name).with_context(|| format!("the program's C library has no {name}"));
        let calls = LoadCalls {
            dlopen: need("dlopen")?,
            dlsym: need("dlsym")?,
            dlerror: need("dlerror")?,
            code: mlv_proc::inject::Code {
                mmap: need("mmap")?,
                munmap: need("munmap")?,
                pause: need("pause")?,
                errno_location: need("__errno_location")?,
                sigreturn: mlv_proc::inject::signal_return(pid)
                    .context("cannot find the code of rt_sigreturn in the program")?,
            },
        };
        let mut files = Files {
            memfd_create: need("memfd_create")?,
            fcntl: need("fcntl")?,
            close: need("close")?,
            from: mlv_proc::launch::high_number(open_files_limit(pid)) - 7,
            made: Vec::new(),
        };
        // The program sees the library on disk if it has that file, too. Its file
        // system can be slow, or its own work: it is looked at while the program
        // runs.
        let on_disk = Library::on_disk().filter(|l| crate::library::seen_by(pid, &l.path()));
        let avoid = avoided_code(pid, &c)?;
        let mut thread = safe_thread(pid, &avoid)?;
        // The chosen thread, stopped, can no longer put itself under a
        // filter, and `safe_thread` passes over one that has; the others may
        // have since the first look: all are looked at again, the moment
        // before the first call.
        if let Some(why) = seccomp_blocker(pid) {
            bail!("{why}{SECCOMP_REFUSED}");
        }
        thread.prepare(&calls.code).context("cannot prepare a thread of the program for calls")?;
        let loaded = load(&mut thread, pid, cfg, &mut files, &calls, on_disk);
        if loaded.is_err() {
            // The memory files go with the failed load.
            files.close(&mut thread);
        }
        loaded
    }

    /// Environment variables for the program: the library in LD_PRELOAD, before
    /// any the user set, where the rings are, and [`ASAN_OPTION`], after the
    /// options of the user's.
    pub fn env(&self) -> Vec<(&'static str, OsString)> {
        let preload = mlv_proc::launch::preloading(&self.library.path());
        let theirs = std::env::var_os("ASAN_OPTIONS").filter(|v| !v.as_bytes().trim_ascii().is_empty());
        let mut options = theirs.unwrap_or_default();
        if !options.is_empty() {
            options.push(":");
        }
        options.push(ASAN_OPTION);
        vec![("LD_PRELOAD", preload), (ENV, self.told()), ("ASAN_OPTIONS", options)]
    }

    /// What the agent is told in [`ENV`].
    fn told(&self) -> OsString {
        let mut told = OsString::from(format!("{}:", self.place));
        told.push(self.library.path());
        told
    }

    /// Descriptors of memlive's that the program must inherit, each with its
    /// number there. The first is that of the rings.
    pub fn fds(&self) -> Vec<(RawFd, RawFd)> {
        let mut fds = vec![(self.rings.as_raw_fd(), self.place.inherited)];
        if let Library::Inherited(file, number) = &self.library {
            fds.push((file.as_raw_fd(), *number));
        }
        fds
    }

    /// Has the agent report the program's calls that change its address
    /// space: for when eBPF does not trace them. Must be called before the
    /// program is released.
    pub fn report_mappings(&self) {
        // SAFETY: as for `set_target`.
        unsafe { (*(self.shared.ptr as *mut Header)).flags |= FLAG_TRACE_MAPPINGS };
    }

    /// Whether the agent reports the program's calls that change its
    /// address space.
    pub fn reports_mappings(&self) -> bool {
        self.shared.header().flags & FLAG_TRACE_MAPPINGS != 0
    }

    /// Only this process records (its children inherit the environment).
    /// Must be called before the program is released.
    pub fn set_target(&self, pid: u32) {
        // SAFETY: the program is held before exec and has not mapped the
        // rings; releasing it (a pipe write) orders this store before its
        // reads.
        unsafe { (*(self.shared.ptr as *mut Header)).target_pid = pid };
    }

    /// The program is pinned by `pin`: once it has ended, the symbolizer of
    /// its stacks reads nothing more by its pid, which may name another
    /// process by then.
    pub fn with_pin(mut self, pin: Option<Arc<mlv_proc::target::Pin>>) -> Agent {
        self.pin = pin;
        self
    }

    /// Has the agent go on recording in the program's children, which
    /// `streams` then follows from their fork. Must be called before the
    /// program is released.
    pub fn follow_forks(&self) {
        // SAFETY: as for `set_target`.
        unsafe { (*(self.shared.ptr as *mut Header)).flags |= FLAG_FOLLOW_FORKS };
    }

    /// Starts reading the rings of process `pid`, before it is released.
    /// The program's events go to `tx`; with `streams`, those of each child
    /// it forks to a stream of the child's own (see [`Agent::follow_forks`]).
    pub fn start(
        self,
        pid: u32,
        tx: SyncSender<Message>,
        clock: fn() -> u64,
        streams: Option<Arc<dyn crate::Streams>>,
    ) -> Result<AgentReader> {
        // Pinned here when the caller did not: the reader reads its mappings
        // by its pid at the record of its start, and its symbolizer later.
        let pin = self.pin.clone().or_else(|| mlv_proc::target::Pin::new(pid).ok().map(Arc::new));
        let codes = Arc::<Codes>::default();
        let symbols = Symbols::spawn(pid, pin.clone(), tx.clone(), clock, Source::Agent, codes.clone());
        let translator = Translator::new(None, crate::resolve_fd)
            .with_source(Source::Agent)
            .with_cap(self.shared.cap as usize)
            .with_symbolizer(symbols.asker());
        // From here on every allocation is seen: from the start when the
        // program has not run yet; loaded into it, from now on.
        let from_start = self.injected.is_none();
        let _ = tx.send(Message::Events(vec![Event::new(clock(), Source::Agent, Body::HeapTraced { from_start })]));
        // memlive is there from now on, before the reader's first round.
        self.shared.header().heartbeat_ns.store(clock(), Ordering::Relaxed);
        // Whoever copies the program at its exit is there before the program
        // runs, or why nobody is.
        let keeper = match self.exit_scan {
            true => Keeper::spawn(self.shared.clone(), clock, wake).map_err(|e| format!("{e:#}")),
            false => Err(SCAN_OFF.to_string()),
        };
        let keeper = match keeper {
            Ok(k) => {
                k.places().follow(pid, pin.clone(), true);
                Some(k)
            }
            Err(why) => {
                let _ = tx.send(Message::Events(vec![no_scan(clock(), why)]));
                None
            }
        };
        let stop = Arc::new(AtomicBool::new(false));
        let shared = self.shared.clone();
        let detach = self.shared.clone();
        let fault_tx = tx.clone();
        let fault_streams = streams.clone();
        // The target's start time, to tell it from a process given its pid
        // after its end.
        let target = Proc::new(tx, translator, None, process_state(pid).map(|(t, _)| t), pin.clone());
        let times = Times::new(clock, self.shared.made_ns);
        let reader = Reader {
            shared: self.shared,
            stop: stop.clone(),
            procs: FastMap::from_iter([(pid, target)]),
            codes,
            ignored: SetApart::default(),
            refused: SetApart::default(),
            refusals: Vec::new(),
            more_refusals: 0,
            refused_records: 0,
            // While the program is held, /proc does not say who it will be (see
            // `Pin::held`).
            owner: self.user.or_else(|| kin(pid)?.owner),
            streams,
            clock,
            times,
            pid,
            started: Instant::now(),
            warned_absent: false,
            told_absent: false,
            injected: self.injected.is_some(),
            stored: self.injected.as_ref().and_then(|_| count_stored(pid, stop.clone())),
            warned_exec: false,
            skipped_seen: 0,
            foreign_seen: 0,
            next_ring: 1,
            window: MAX_WINDOW,
            behind: false,
            round: 0,
            unknown: 0,
            draining: Vec::new(),
            pin,
            grace: {
                let shared = shared.clone();
                Grace::new("mlv-agent-grace", move || wake(&shared))
            },
            quiet: Quiet::Reading,
            start_readings: Share::new(Instant::now()),
            places: keeper.as_ref().map(|k| k.places().clone()),
        };
        let thread = thread::Builder::new()
            .name("mlv-agent".into())
            .spawn(move || {
                // Its fault stops the heap, and the agent in the program,
                // whose rings nobody reads any more: a program that waits
                // for room in them would wait for ever. Unless the agent
                // stopped by itself first, which says so in the same word.
                let stops = Layers::of(&[Layer::Heap]);
                let children = fault_streams.as_deref();
                let failed = || {
                    let _ = detach.header().detached.compare_exchange(0, DETACHED, Ordering::AcqRel, Ordering::Acquire);
                };
                crate::guard_reader(Collector::Agent, stops, clock, &fault_tx, children, failed, || reader.run());
            })
            .context("cannot start the agent reader thread")?;
        Ok(AgentReader {
            stop,
            thread: Some(thread),
            keeper,
            shared,
            rings: self.rings,
            _library: (self.library, self.library_copy),
            _stand_in: self.stand_in,
            injected: self.injected,
            _symbols: symbols,
        })
    }
}

/// Functions of the C library a thread must not be stopped in, nor be called
/// from, to call dlopen: the malloc family (its arena locks), the dynamic
/// loader's entry points (its lock), and fork (which takes both). And the wait
/// for one of the C library's own locks, an arena's among them, which malloc's
/// internal functions reach with no return address into malloc (see
/// `mlv_proc::inject::Thread::at_safe_point`).
const UNSAFE_FUNCTIONS: [&str; 31] = [
    "malloc",
    "free",
    "calloc",
    "realloc",
    "reallocarray",
    "memalign",
    "aligned_alloc",
    "posix_memalign",
    "valloc",
    "pvalloc",
    "free_sized",
    "free_aligned_sized",
    "malloc_trim",
    "malloc_usable_size",
    "malloc_info",
    "malloc_stats",
    "mallinfo",
    "mallinfo2",
    "mallopt",
    "dlopen",
    "dlmopen",
    "dlclose",
    "dlsym",
    "dlvsym",
    "dladdr",
    "dladdr1",
    "dlinfo",
    "dl_iterate_phdr",
    "fork",
    "_Fork",
    "__lll_lock_wait_private",
];

/// A shared library as process `pid` maps it: where it is loaded, and its
/// dynamic symbols.
struct ProgramLibrary {
    bias: u64,
    symbols: std::collections::HashMap<String, (u64, u64)>,
}

impl ProgramLibrary {
    /// The library of `pid` whose file name starts with `prefix` (the C
    /// library, `libc.so`, by any name `mlv_proc::mapped::is_libc` knows),
    /// read as the very file it maps: a library replaced on disk since it was
    /// loaded (an upgrade under a long-running program), or a path that leads
    /// elsewhere now, is never read in its place, and a library that cannot be
    /// confirmed is refused. A library loaded more than once (`dlmopen` loads
    /// one in each namespace) is the program's own namespace's, which the
    /// dynamic loader's list tells.
    fn find(pid: u32, prefix: &str) -> Result<ProgramLibrary> {
        use mlv_proc::mapped;
        let maps = mapped::read(pid).context("cannot read the program's mappings")?;
        let c_library = prefix == "libc.so";
        let loads =
            loads(&maps, |name| if c_library { mapped::is_libc(name) } else { name.starts_with(prefix.as_bytes()) });
        let m = match loads.as_slice() {
            [] => bail!("no {prefix} in the program's mappings"),
            [one] => *one,
            several => base_namespace(pid, &maps, several).with_context(|| {
                format!("{prefix} is loaded {} times (dlmopen), and none is the program's own", several.len())
            })?,
        };
        if c_library && mapped::is_musl(m.file_name()) {
            bail!("the program uses musl ({}), but the agent only works with glibc", m.name());
        }
        ProgramLibrary::read(pid, m)
    }

    /// The library that mapping `m` of `pid`, at offset 0, loads.
    fn read(pid: u32, m: &mlv_proc::mapped::Mapping) -> Result<ProgramLibrary> {
        use mlv_proc::mapped;
        use object::{Object, ObjectSegment, ObjectSymbol};
        let name = m.name();
        let data = mapped::open(pid, m, mapped::MAX_FILE_BYTES)
            .and_then(|f| f.read())
            .with_context(|| format!("memlive cannot confirm that {name} is the file that the program uses"))?;
        let file = object::File::parse(&*data).context("not an ELF file")?;
        let first = file.segments().map(|s| s.address()).min().unwrap_or(0);
        let symbols = file
            .dynamic_symbols()
            .filter(|s| s.is_definition())
            .filter_map(|s| Some((s.name().ok()?.to_string(), (s.address(), s.size()))))
            .collect();
        Ok(ProgramLibrary { bias: m.start.wrapping_sub(first), symbols })
    }

    fn symbol(&self, name: &str) -> Option<u64> {
        self.symbols.get(name).map(|&(a, _)| self.bias + a)
    }

    fn range(&self, name: &str) -> Option<(u64, u64)> {
        self.symbols.get(name).map(|&(a, n)| (self.bias + a, self.bias + a + n.max(1)))
    }
}

/// The mappings of `maps` that load a file whose name passes `wanted`: each
/// load of a library starts with its mapping at offset 0.
fn loads(maps: &[mlv_proc::mapped::Mapping], wanted: impl Fn(&[u8]) -> bool) -> Vec<&mlv_proc::mapped::Mapping> {
    maps.iter().filter(|m| m.is_file() && m.offset == 0 && wanted(m.file_name())).collect()
}

/// Of `loads`, the mappings at offset 0 of one library loaded several times
/// (`dlmopen` loads a library once in each namespace), the one of the
/// program's own namespace, whose objects the dynamic loader lists (see
/// [`objects`]).
fn base_namespace<'a>(
    pid: u32,
    maps: &'a [mlv_proc::mapped::Mapping],
    loads: &[&'a mlv_proc::mapped::Mapping],
) -> Result<&'a mlv_proc::mapped::Mapping> {
    objects(pid, maps)?
        .into_iter()
        .find(|o| loads.iter().any(|l| std::ptr::eq(*l, *o)))
        .context("the dynamic loader's list names none of them")
}

/// The objects of the program's own namespace, in the order of the dynamic
/// loader's list (`_r_debug.r_map`; glibc lists its other namespaces apart,
/// from `_r_debug_extended.r_next`), each as the mapping at offset 0 that
/// loads it: the executable first, the libraries of LD_PRELOAD next, then
/// those needed, each before those it needs. The loader serves every
/// namespace from one load. Each entry of its list names its object's
/// dynamic section (`l_ld`), which lies in the object's span; an entry whose
/// dynamic section is in no file's mapping (the vDSO's) is left out.
fn objects(pid: u32, maps: &[mlv_proc::mapped::Mapping]) -> Result<Vec<&mlv_proc::mapped::Mapping>> {
    use mlv_core::memory::MemoryReader;
    let loader = match self::loads(maps, |name| name.starts_with(b"ld-linux")).as_slice() {
        [one] => ProgramLibrary::read(pid, one).context("cannot read the dynamic loader")?,
        _ => bail!("the dynamic loader is not mapped once"),
    };
    let r_debug = loader.symbol("_r_debug").context("the dynamic loader has no _r_debug")?;
    let memory = mlv_proc::ProcessMemory::new(pid);
    let word = |at: u64| {
        let mut b = [0u8; 8];
        (memory.read(at, &mut b) == Ok(8)).then(|| u64::from_ne_bytes(b)).context("cannot read the loader's list")
    };
    let mut found = Vec::new();
    // struct r_debug: an int (padded), then the first entry. struct
    // link_map: l_addr, l_name, l_ld, l_next.
    let mut entry = word(r_debug + 8)?;
    for _ in 0..4096 {
        if entry == 0 {
            return Ok(found);
        }
        let dynamic = word(entry + 16)?;
        if let Some(m) = maps.iter().find(|m| m.contains(dynamic) && m.is_file()) {
            let load = loads(maps, |_| true).into_iter().filter(|l| l.same_file(m) && l.start <= dynamic);
            found.extend(load.max_by_key(|l| l.start));
        }
        entry = word(entry + 24)?;
    }
    bail!("the dynamic loader's list does not end")
}

/// Why a program whose executable defines malloc (tcmalloc linked in)
/// cannot have the agent loaded: its own calls reach that malloc directly,
/// through no slot the agent could take over.
pub const OWN_MALLOC: &str = "the program has its own malloc and calls it directly";

/// Whether the executable of process `pid` defines malloc itself (see
/// [`OWN_MALLOC`]).
pub fn defines_malloc(pid: u32) -> bool {
    use mlv_proc::mapped;
    use object::{Object, ObjectSymbol};
    let Ok(data) = mapped::open_exe(pid, mapped::MAX_FILE_BYTES).and_then(|f| f.read()) else { return false };
    let Ok(file) = object::File::parse(&*data) else { return false };
    file.dynamic_symbols().any(|s| s.is_definition() && s.name() == Ok("malloc"))
}

/// The program's functions that open the agent, and the code that a thread is
/// prepared for calls with.
struct LoadCalls {
    dlopen: u64,
    dlsym: u64,
    dlerror: u64,
    code: mlv_proc::inject::Code,
}

impl LoadCalls {
    /// Has the program open the library at `path`; its handle.
    fn open(&self, thread: &mut Thread, path: &Path) -> Result<u64> {
        let path = [path.as_os_str().as_bytes(), b"\0"].concat();
        let how = (libc::RTLD_NOW | libc::RTLD_LOCAL) as u64;
        let handle = thread.call(self.dlopen, &[Arg::Bytes(&path), Arg::Int(how)])?;
        if handle == 0 {
            // The program would find the message at its next call of dlerror.
            let why = thread.call(self.dlerror, &[])?;
            bail!("the program could not open the agent: {}", thread.read_string(why, 512));
        }
        Ok(handle)
    }

    /// Has the program open the agent's library: the one `on_disk` that it sees,
    /// if it may load code from there, or else one in a memory file that it makes.
    fn open_library(
        &self,
        thread: &mut Thread,
        pid: u32,
        files: &mut Files,
        on_disk: Option<Library>,
    ) -> Result<(Library, u64)> {
        if let Some(library) = on_disk
            && let Ok(handle) = self.open(thread, &library.path())
        {
            return Ok((library, handle));
        }
        let number = files.make(thread, c"libmlv_agent.so")?;
        let library = Library::in_memory(copy_fd(pid, thread.tid(), number)?, number)?;
        // The calling thread's directory, not the process's: once the main
        // thread has exited while others run on, the process's holds no
        // descriptors.
        let handle = self.open(thread, format!("/proc/thread-self/fd/{number}").as_ref())?;
        Ok((library, handle))
    }
}

/// The memory files that a running program makes for the agent.
struct Files {
    memfd_create: u64,
    fcntl: u64,
    close: u64,
    /// The lowest number that a descriptor of one gets, if one from there on is
    /// free (see `mlv_proc::launch::high_numbers`).
    from: RawFd,
    /// The descriptors that are open.
    made: Vec<RawFd>,
}

impl Files {
    /// Has the program make a memory file, to be sealed once it is sized; its
    /// number there. It closes as the program executes another, unless the agent
    /// passes it on.
    fn make(&mut self, thread: &mut Thread, name: &CStr) -> Result<RawFd> {
        let int = |n: RawFd| Arg::Int(n as i64 as u64);
        let flags = (libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC) as RawFd;
        let low = thread.call(self.memfd_create, &[Arg::Bytes(name.to_bytes_with_nul()), int(flags)])? as RawFd;
        if low < 0 {
            bail!("the program could not make a memory file");
        }
        self.made.push(low);
        let high = thread.call(self.fcntl, &[int(low), int(libc::F_DUPFD_CLOEXEC), int(self.from)])? as RawFd;
        if high < 0 {
            return Ok(low);
        }
        thread.call(self.close, &[int(low)])?;
        self.made.pop();
        self.made.push(high);
        Ok(high)
    }

    /// Closes those that are open.
    fn close(&mut self, thread: &mut Thread) {
        for fd in self.made.drain(..) {
            let _ = thread.call(self.close, &[Arg::Int(fd as u64)]);
        }
    }
}

/// The limit on open files of process `pid`.
fn open_files_limit(pid: u32) -> u64 {
    // SAFETY: rlimit is plain data, which prlimit fills.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-pointer, and no limit to set.
    let known = unsafe { libc::prlimit(pid as i32, libc::RLIMIT_NOFILE, std::ptr::null(), &mut limit) } == 0;
    if known { limit.rlim_cur } else { 1024 }
}

/// With `thread` stopped in process `pid`: has the program make the memory file
/// for the rings, lays them out, opens the library and calls its entry point.
/// `on_disk` is the library that the program sees on disk, if it does.
fn load(
    thread: &mut Thread,
    pid: u32,
    cfg: &AgentConfig,
    files: &mut Files,
    calls: &LoadCalls,
    on_disk: Option<Library>,
) -> Result<Agent> {
    let (library, handle) = calls.open_library(thread, pid, files, on_disk)?;
    let inherited = files.make(thread, c"memlive-agent-rings")?;
    let mut agent = Agent::with_rings(cfg, copy_fd(pid, thread.tid(), inherited)?, inherited, library)?;
    agent.set_target(pid);
    let entry = thread.call(calls.dlsym, &[Arg::Int(handle), Arg::Bytes(b"memlive_agent_attach\0")])?;
    let detach = thread.call(calls.dlsym, &[Arg::Int(handle), Arg::Bytes(b"memlive_agent_detach\0")])?;
    if entry == 0 || detach == 0 {
        bail!("the agent loaded into the program has no entry point");
    }
    let told = [agent.told().as_bytes(), b"\0"].concat();
    let now = Arg::Int(mlv_proc::clock::monotonic_ns());
    match thread.call(entry, &[Arg::Bytes(&told), now])? as i64 as i32 {
        -2 => bail!(
            "another memlive traces the program with its agent already. (If that memlive was just killed, try again \
             in {} seconds)",
            SILENT_NS / 1_000_000_000
        ),
        -3 => return Err(StillStopping.into()),
        ..0 => bail!("the agent did not start in the program"),
        // The agent has stopped again, its descriptors left to the caller
        // to close.
        0 => bail!("the agent found no calls of the program's allocator to take over"),
        _ => {}
    }
    agent.injected = Some(Injected { pid, detach, code: calls.code });
    Ok(agent)
}

/// Whether `addr` lies in a mapping of the agent's library in process
/// `pid`: the program image it was loaded into is still there. The maps
/// are read through a thread that shows them (see
/// `mlv_proc::target::memory_thread`), as everywhere in this file.
fn agent_mapped_at(pid: u32, addr: u64) -> bool {
    let Ok(maps) = mlv_proc::target::read_maps_text(pid) else { return false };
    maps.lines().any(|l| {
        let Some((s, e)) = l.split_whitespace().next().and_then(|r| r.split_once('-')) else { return false };
        let (Ok(s), Ok(e)) = (u64::from_str_radix(s, 16), u64::from_str_radix(e, 16)) else { return false };
        (s..e).contains(&addr) && l.contains("libmlv_agent")
    })
}

/// The code a thread chosen for the calls must not be stopped in, nor have
/// a frame in (see `mlv_proc::inject::Thread::at_safe_point`), in process
/// `pid` whose C library is `c`: the C library's functions of
/// [`UNSAFE_FUNCTIONS`], the dynamic loader's code, and the code of the
/// library that provides the program's malloc when it is not the C library
/// (see [`malloc_library_code`]).
fn avoided_code(pid: u32, c: &ProgramLibrary) -> Result<Vec<(u64, u64)>> {
    let maps = mlv_proc::mapped::read(pid).context("cannot read the program's mappings")?;
    let mut avoid: Vec<(u64, u64)> = UNSAFE_FUNCTIONS.iter().filter_map(|n| c.range(n)).collect();
    avoid.extend(loader_code(pid));
    avoid
        .extend(malloc_library_code(pid, &maps).context("cannot find the library that provides the program's malloc")?);
    Ok(avoid)
}

/// Every executable mapping of the library that `malloc` resolves to in
/// process `pid`, when it is not the C library (jemalloc, tcmalloc,
/// mimalloc); none when it is. Such a library's functions take locks of
/// their own, which the allocations of the injected `dlopen` take too, and
/// may wait in a system call while they hold one (for another of its locks,
/// say), as glibc's malloc never does: a thread with a frame anywhere in its
/// code is passed over, since no list of its functions could name every one
/// that holds a lock. The dynamic loader resolves a symbol to the first
/// object of the program's namespace that defines it, in the order of its
/// list (see [`objects`]). The objects after the C library, which defines
/// malloc, are not looked at; nor is the executable, refused before this
/// when it defines malloc (see [`defines_malloc`]).
fn malloc_library_code(pid: u32, maps: &[mlv_proc::mapped::Mapping]) -> Result<Vec<(u64, u64)>> {
    for load in objects(pid, maps)?.into_iter().skip(1) {
        if mlv_proc::mapped::is_libc(load.file_name()) {
            return Ok(Vec::new());
        }
        let library = ProgramLibrary::read(pid, load).with_context(|| format!("cannot read {}", load.name()))?;
        if library.symbol("malloc").is_some() {
            let code = maps.iter().filter(|m| m.executable() && m.same_file(load));
            return Ok(code.map(|m| (m.start, m.end)).collect());
        }
    }
    bail!("the dynamic loader's list has no C library")
}

/// C's functions that allocate and free, which a program can store pointers to.
const ALLOCATION_FUNCTIONS: [&str; 10] = [
    "malloc",
    "calloc",
    "realloc",
    "reallocarray",
    "memalign",
    "aligned_alloc",
    "posix_memalign",
    "valloc",
    "pvalloc",
    "free",
];

/// The addresses of [`ALLOCATION_FUNCTIONS`] in process `pid`: of each, the one
/// that the dynamic loader finds first (see [`malloc_library_code`]).
fn allocation_functions(pid: u32) -> Result<Vec<u64>> {
    let maps = mlv_proc::mapped::read(pid)?;
    let (mut missing, mut found) = (ALLOCATION_FUNCTIONS.to_vec(), Vec::new());
    for load in objects(pid, &maps)? {
        let library = ProgramLibrary::read(pid, load)?;
        missing.retain(|name| library.symbol(name).inspect(|&at| found.push(at)).is_none());
        if missing.is_empty() || mlv_proc::mapped::is_libc(load.file_name()) {
            break;
        }
    }
    Ok(found)
}

/// Counts the pointers to [`ALLOCATION_FUNCTIONS`] that process `pid` stored
/// itself, on a thread of its own, until `stop` is set.
fn count_stored(pid: u32, stop: Arc<AtomicBool>) -> Option<JoinHandle<Stored>> {
    let count = move || stored::pointers_to(&allocation_functions(pid).unwrap_or_default(), pid, &stop);
    thread::Builder::new().name("mlv-stored".into()).spawn(count).ok()
}

/// The dynamic loader's code in process `pid`.
fn loader_code(pid: u32) -> Option<(u64, u64)> {
    let maps = mlv_proc::target::read_maps_text(pid).ok()?;
    maps.lines().find_map(|l| {
        let mut f = l.split_whitespace();
        let (range, perms) = (f.next()?, f.next()?);
        let name = f.nth(3)?.rsplit('/').next()?;
        if !perms.contains('x') || !name.starts_with("ld-linux") {
            return None;
        }
        let (s, e) = range.split_once('-')?;
        Some((u64::from_str_radix(s, 16).ok()?, u64::from_str_radix(e, 16).ok()?))
    })
}

/// Why loading the agent into running process `pid` would be refused or fail
/// for the state of the program's threads, told without stopping any (for
/// `memlive doctor PID`): a thread under seccomp, a program stopped by job
/// control, or a thread another tracer holds already (a debugger, or
/// strace), since a thread can have only one tracer and the load needs to
/// trace one. `None` when none of these holds; the load may still fail for a
/// reason only trying tells.
pub fn load_blocker(pid: u32) -> Option<String> {
    if let Some(why) = seccomp_blocker(pid) {
        return Some(why);
    }
    let tasks = std::fs::read_dir(format!("/proc/{pid}/task")).ok()?;
    for tid in tasks.filter_map(|t| t.ok()?.file_name().to_str()?.parse::<u32>().ok()) {
        let Ok(status) = std::fs::read(format!("/proc/{pid}/task/{tid}/status")) else { continue };
        let status = String::from_utf8_lossy(&status);
        let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name)).map_or("", str::trim);
        // 'T': stopped by job control ('t' is a stop for a tracer).
        if field("State:").starts_with('T') {
            return Some(mlv_proc::inject::JobStopped.to_string());
        }
        if let Ok(tracer) = field("TracerPid:").parse::<u32>()
            && tracer != 0
        {
            let name = std::fs::read_to_string(format!("/proc/{tracer}/comm")).unwrap_or_default();
            return Some(format!(
                "thread {tid} of the program is already traced by {} (thread {tracer}), for example a debugger or \
                 strace, and Linux allows only one at a time",
                mlv_core::text::printable(name.trim_end())
            ));
        }
    }
    None
}

/// Said after the reason a program's seccomp state rules the agent out.
const SECCOMP_REFUSED: &str = ". memlive never loads the agent into such a program, because the seccomp filter could \
                               kill it";

/// Why the program's seccomp state rules the agent out, if it does: a thread
/// under seccomp (mode 1, strict, or 2, a filter), whose filter may kill the
/// program at a system call the injection or the agent makes in it, or a thread
/// whose mode cannot be read. Every thread's `/proc/PID/task/TID/status` is
/// read, as bytes: a filter may be one thread's own (a sandboxed worker's), and
/// a name that is not UTF-8 is no reason to see none. Reading the process's
/// status alone, as text, would miss one thread's filter, and pass the check on
/// such a name.
pub(crate) fn seccomp_blocker(pid: u32) -> Option<String> {
    let tasks = match std::fs::read_dir(format!("/proc/{pid}/task")) {
        Ok(tasks) => tasks,
        Err(e) => return Some(format!("memlive could not list the program's threads ({e})")),
    };
    tasks.filter_map(|t| t.ok()?.file_name().to_str()?.parse::<u32>().ok()).find_map(|tid| thread_seccomp(pid, tid))
}

/// Why thread `tid`'s seccomp state rules the agent out, if it does (see
/// [`seccomp_blocker`]); a thread that has ended does not.
fn thread_seccomp(pid: u32, tid: u32) -> Option<String> {
    let status = match std::fs::read(format!("/proc/{pid}/task/{tid}/status")) {
        Ok(status) => status,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) => return None,
        Err(e) => return Some(format!("memlive could not read the seccomp mode of thread {tid} of the program ({e})")),
    };
    let field = status.split(|&b| b == b'\n').find_map(|l| l.strip_prefix(b"Seccomp:"));
    match field.map(|v| std::str::from_utf8(v).ok().and_then(|v| v.trim().parse::<u32>().ok())) {
        // A kernel without seccomp, or no filter.
        None | Some(Some(0)) => None,
        Some(Some(mode)) => Some(format!("thread {tid} of the program runs under seccomp (Seccomp: {mode})")),
        Some(None) => Some(format!("memlive could not read the seccomp mode of thread {tid} of the program")),
    }
}

/// How long a thread is waited for to stop while one is looked for: one
/// that takes longer is in a wait nothing interrupts (the parent of a
/// `vfork`, say) and is passed over. The kernel lets go of it once the
/// injection is over (see `mlv_proc::inject`).
const STOP_LIMIT: Duration = Duration::from_millis(200);

/// A thread of `pid` stopped at a safe point (see `mlv_proc::inject`), and
/// under no seccomp filter: each thread in turn, the main one first, then
/// all again a few milliseconds later, for at most a second. Fails at once
/// for a program stopped by job control (`mlv_proc::inject::JobStopped`),
/// which is left stopped. When no thread could be stopped at all, says why
/// the first could not, as the stop of every thread does (a tracer there
/// already, say).
///
/// A thread under seccomp is passed over, looked at once it is stopped and can
/// no longer put itself under a filter: the calls made through it, the
/// executable mapping of the parking page first, may be ones its filter kills
/// the program for. The load refuses a program with such a thread before it
/// gets here, but a thread may put itself under a filter after the load: chosen
/// for the detach, as memlive ends, its filter could kill the program with
/// SIGSYS as the page is mapped (with a filter that kills on an executable
/// `mmap`, say).
fn safe_thread(pid: u32, avoid: &[(u64, u64)]) -> Result<mlv_proc::inject::Thread> {
    use crate::cfi::Rule;
    use mlv_proc::inject::{FrameRule, JobStopped, Thread};
    // The rules by which each thread's stack is walked, read from the
    // program's files once for all threads.
    let mut unwinder = crate::cfi::Unwinder::new(pid);
    let mut rule = |at: u64| match unwinder.rule(at) {
        Rule::Frameless { cfa, ra, fp } => FrameRule::Frameless { cfa, ra, fp },
        Rule::LinkRegister { cfa, fp } => FrameRule::LinkRegister { cfa, fp },
        Rule::Framed { cfa } => FrameRule::Framed { cfa },
        Rule::Outermost => FrameRule::Outermost,
        Rule::Chained | Rule::Go | Rule::Unknown | Rule::NoCode => FrameRule::Unknown,
    };
    // Why a thread could not be stopped, the first time one could not, and
    // whether any could.
    let (mut refused, mut stopped): (Option<anyhow::Error>, bool) = (None, false);
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let mut tids: Vec<u32> = std::fs::read_dir(format!("/proc/{pid}/task"))?
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .collect();
        tids.sort_by_key(|&t| t != pid);
        for tid in tids {
            let t = match Thread::stop(pid, tid, STOP_LIMIT) {
                Ok(t) => t,
                // Every thread of the program is in that stop.
                Err(e) if e.is::<JobStopped>() => return Err(e),
                Err(e) => {
                    refused.get_or_insert(e);
                    continue;
                }
            };
            stopped = true;
            if thread_seccomp(pid, tid).is_none() && t.at_safe_point(avoid, &mut rule) && t.has_stack_room() {
                return Ok(t);
            }
        }
        if Instant::now() >= deadline {
            const UNSAFE: &str = "no thread of the program was at a safe point to load the agent (waiting in a \
                                  system call, outside malloc and the dynamic loader, with enough free stack)";
            return Err(match (stopped, refused) {
                (false, Some(why)) => why.context("memlive could not stop any thread of the program to load the agent"),
                (true, Some(why)) => anyhow::anyhow!(
                    "{UNSAFE}. memlive also could not stop one of the threads: \
                                                      {why:#}"
                ),
                (_, None) => anyhow::anyhow!("{UNSAFE}"),
            });
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// Detaches an agent loaded into a running program: its old slots back
/// (`memlive_agent_detach`, called by a thread at a safe point, stopped from
/// a thread of memlive's own made for the detach, as for the load). The
/// agent gives the rings' pages back then, of which the program keeps only
/// an empty mapping (see [`release_rings`]).
fn detach(i: &Injected, avoid: &[(u64, u64)]) -> Result<()> {
    mlv_proc::inject::on_tracer_thread(|| {
        let mut t = safe_thread(i.pid, avoid)?;
        t.prepare(&i.code)?;
        t.call(i.detach, &[])?;
        Ok(())
    })?
}

/// Gives the pages of the rings back to the system, for every process that maps
/// them: punched out of the memory file, all but the first page, whose header
/// keeps the stop word, which an agent preloaded into a program the target
/// executed, or into a child that outlives memlive, reads at its next call
/// before it stops too.
fn release_rings(rings: &OwnedFd) {
    // SAFETY: punches our own memory file; the result does not matter.
    unsafe {
        let page = libc::sysconf(libc::_SC_PAGESIZE).max(4096);
        let len = libc::lseek(rings.as_raw_fd(), 0, libc::SEEK_END);
        if len > page {
            libc::fallocate(
                rings.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                page,
                len - page,
            );
        }
    }
}

/// Reads the agent's rings until dropped; then reads them one last time,
/// and detaches an agent loaded into a running program.
///
/// Drop it only while what it sends into is read, or gone: its thread, and
/// the symbolizer's, wait for room in a full pipeline, and the drop waits
/// for them. Its own thread gives up [`STOP_WAIT`] after the drop asked it
/// to stop; the symbolizer's does not.
pub struct AgentReader {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// Copies programs at their exit. It stops first: the reader sends what
    /// its last copy came to.
    keeper: Option<Keeper>,
    shared: Arc<Shared>,
    rings: OwnedFd,
    /// Open for the programs that are executed, which find them through memlive.
    _library: (Library, Option<OwnedFd>),
    /// See [`AgentConfig::user`].
    _stand_in: Option<StandIn>,
    injected: Option<Injected>,
    /// Stops after the reader, which holds its sender.
    _symbols: Symbols,
}

impl AgentReader {
    /// How many program images have started the agent so far.
    pub fn images(&self) -> u32 {
        self.shared.header().images.load(Ordering::Relaxed)
    }

    /// Tells in which programs the agent is, also once the reader is gone.
    pub fn presence(&self) -> Arc<dyn AgentPresence> {
        self.shared.clone()
    }
}

impl AgentPresence for Shared {
    fn starts(&self) -> u32 {
        self.header().images.load(Ordering::Acquire)
    }

    fn came_to_exit(&self, pid: u32) -> Option<bool> {
        let place = self.header().exits.iter().find(|place| place.pid.load(Ordering::Acquire) == pid)?;
        Some(place.state.load(Ordering::Acquire) != EXIT_READY)
    }
}

impl Drop for AgentReader {
    fn drop(&mut self) {
        drop(self.keeper.take());
        self.stop.store(true, Ordering::Relaxed);
        // It may sleep until a record comes.
        wake(&self.shared);
        if let Some(t) = self.thread.take() {
            mlv_core::fault::join(t);
        }
        // Every agent of these rings stops recording: one loaded into the
        // program, and one preloaded into a program it executed, whose
        // slots cannot be written back. Unless they stopped by themselves
        // already, memlive having been silent: then the one loaded into the
        // program has written its slots back.
        let stopped = self.shared.header().detached.compare_exchange(0, DETACHED, Ordering::AcqRel, Ordering::Acquire);
        // A program that has ended (a zombie included) has nothing to
        // detach, nor one that executed another since: the agent loaded is
        // gone with its image.
        if let Some(i) = self.injected.take()
            && stopped != Err(SILENT)
            && process_state(i.pid).is_some_and(|(_, alive)| alive)
            && agent_mapped_at(i.pid, i.detach)
        {
            // If no thread can make the call (none at a safe point, each
            // one under seccomp, which a thread may have put itself under
            // since the load, or the program stopped by job control), or
            // the code a thread must not be in cannot be told, the agent
            // sees the stop word at the program's next call into it, and
            // detaches by itself.
            let avoid = ProgramLibrary::find(i.pid, "libc.so").and_then(|c| avoided_code(i.pid, &c));
            if let Ok(avoid) = avoid {
                let _ = detach(&i, &avoid);
            }
        }
        release_rings(&self.rings);
    }
}

/// Counters summed over rings.
#[derive(Clone, Copy, Debug, Default)]
struct Totals {
    calls: u64,
    lost: u64,
    sampled: u64,
    sampled_ns: u64,
    blocked_ns: u64,
}

impl Totals {
    /// Adds ring `r`'s counters, which the program can write anything into: the
    /// sums saturate.
    fn add_ring(&mut self, r: &RingHeader) {
        self.calls = self.calls.saturating_add(r.calls.load(Ordering::Relaxed));
        self.lost = self.lost.saturating_add(r.lost.load(Ordering::Relaxed));
        self.sampled = self.sampled.saturating_add(r.sampled.load(Ordering::Relaxed));
        self.sampled_ns = self.sampled_ns.saturating_add(r.sampled_ns.load(Ordering::Relaxed));
        self.blocked_ns = self.blocked_ns.saturating_add(r.blocked_ns.load(Ordering::Relaxed));
    }
}

/// Wakes the writer of ring `r` if it waits for room (the agent's
/// `wait_for_room`), now that the tail has moved: the full fence orders the
/// tail's store before the word's load, as the writer orders its store of the
/// word before its load of the tail, so that one of the two sees the other's.
fn wake_writer(r: &RingHeader) {
    std::sync::atomic::fence(Ordering::SeqCst);
    if r.waiting.load(Ordering::Relaxed) != 0 && r.waiting.swap(0, Ordering::Relaxed) != 0 {
        // SAFETY: a futex wake on a valid, aligned word of the shared
        // mapping; waking no one is harmless.
        unsafe { libc::syscall(libc::SYS_futex, r.waiting.as_ptr(), libc::FUTEX_WAKE, i32::MAX) };
    }
}

/// Counts `n` records of ring `r` as read. Only the reader writes the counter.
fn count_read(r: &RingHeader, n: u64) {
    r.read.store(r.read.load(Ordering::Relaxed).wrapping_add(n), Ordering::Relaxed);
}

/// Whether ring `i` (not the fallback ring) was stopped by the agent for
/// having two writers (see [`RING_BROKEN`]).
fn broken(shared: &Shared, i: u32) -> bool {
    i < shared.slots() && shared.ring(i).state.load(Ordering::Acquire) == RING_BROKEN
}

/// The length of the record whose header is `h`, if it is one an agent
/// writes: its frames and text after the header, at most [`MAX_FRAMES`]
/// words of them.
fn record_len(h: &RecordHeader) -> Option<u64> {
    // Annotations and names carry text after their frames.
    let body = h.nframes as usize * 8 + (h.payload as usize).next_multiple_of(8);
    (h.len as usize == RECORD_HEADER_BYTES + body && body <= MAX_FRAMES * 8).then_some(h.len as u64)
}

/// When the record whose header is `h` was made: the earlier of its entry
/// and exit times.
fn stamp(h: &RecordHeader) -> u64 {
    h.entry_ns.min(h.ts_ns)
}

/// A process whose records the reader turns into events: the launched
/// program, or a child followed from its fork, with an address space and so a
/// translator of its own.
struct Proc {
    tx: SyncSender<Message>,
    translator: Translator,
    /// Events read and not sent yet: newer than a record still unread in
    /// one of its rings (see `Reader::horizon`).
    held: Vec<Event>,
    /// Counters of its rings that were given back (their thread exited).
    retired: Totals,
    reported_lost: u64,
    /// Records of its rings lost to damage, not reported yet: records that did
    /// not add up, or a head or tail no writer leaves; and the records of rings
    /// two writers wrote.
    damaged: u64,
    broken: u64,
    /// Program images it started the agent in; the target's first is its
    /// start, any later one a program it executed.
    images: u32,
    /// The program it runs, as the agent reported it at its start: what a
    /// child it forks runs too.
    id: Option<Identity>,
    /// When it started (field 22 of its stat file), to tell it from a later
    /// process with its pid.
    started: Option<u64>,
    /// A child's own symbolizer; the target's belongs to the reader.
    symbols: Option<Symbols>,
    /// The process, pinned as its first record was taken: what is read by
    /// its pid is its own only while the pin holds (see [`Reading::take`]).
    pin: Option<Arc<mlv_proc::target::Pin>>,
}

impl Proc {
    fn new(
        tx: SyncSender<Message>,
        translator: Translator,
        symbols: Option<Symbols>,
        started: Option<u64>,
        pin: Option<Arc<mlv_proc::target::Pin>>,
    ) -> Proc {
        Proc {
            tx,
            translator,
            held: Vec::new(),
            retired: Totals::default(),
            reported_lost: 0,
            damaged: 0,
            broken: 0,
            images: 0,
            id: None,
            started,
            symbols,
            pin,
        }
    }
}

/// When process `pid` started, in clock ticks since boot (field 22 of its
/// stat file), and whether it still runs (it is neither a zombie nor gone).
fn process_state(pid: u32) -> Option<(u64, bool)> {
    kin(pid).map(|k| (k.started, k.running))
}

/// What the kernel says of a process, to confirm one the agent's memory
/// names (see [`Reader::unconfirmed`]).
struct Kin {
    /// Its parent now.
    parent: u32,
    /// When it started, in clock ticks since boot (field 22 of its stat
    /// file).
    started: u64,
    /// Whether it still runs: it is neither a zombie nor gone.
    running: bool,
    /// Who owns its files in /proc: its effective user while it may be
    /// read by that user, root once it is not dumpable (it executed a
    /// setuid or setgid program, or a program with file capabilities, or
    /// said so itself), or the root of its user namespace there. One that is
    /// ending or a zombie, which has no memory left, by its effective user (the
    /// owner of its directory).
    owner: Option<u32>,
}

fn kin(pid: u32) -> Option<Kin> {
    let stat = crate::read_text(format!("/proc/{pid}/stat")).ok()?;
    // Fields after the command name, which is in parentheses and may hold
    // spaces: field 3 (the state) is the first one after ")".
    let rest = stat.rsplit_once(')')?.1;
    let f: Vec<&str> = rest.split_whitespace().collect();
    let (state, parent, started) = (*f.first()?, f.get(1)?.parse().ok()?, f.get(22 - 3)?.parse().ok()?);
    // A main thread that exited while others run on is a zombie in a
    // process that runs, whose files are root's: other threads tell (see
    // `mlv_proc::target::is_alive` and `mlv_proc::target::owner`).
    let running = !matches!(state, "Z" | "X") || mlv_proc::target::is_alive(pid);
    Some(Kin { parent, started, running, owner: mlv_proc::target::owner_to_the_end(pid) })
}

/// Clock ticks since boot now, the unit of a process's start time in its
/// stat file.
fn boot_ticks() -> u64 {
    boot_ns() / tick_ns()
}

/// Nanoseconds since boot, those in which the machine slept included.
fn boot_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: a valid timespec to fill.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// How long a clock tick is: 10 ms.
fn tick_ns() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let hz = (unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).max(1) as u64;
    (1_000_000_000 / hz).max(1)
}

/// The end of the clock tick in which a process started, `started` ticks after boot,
/// by the clock of the events.
fn started_by(started: u64) -> u64 {
    let ago = boot_ns().saturating_sub((started + 1) * tick_ns());
    mlv_proc::clock::monotonic_ns().saturating_sub(ago)
}

/// How many rings are read one inside another at most (see [`Reader::draining`]). A
/// record can need what another ring holds first, as a child's first record needs what
/// its parent wrote, whose own first record can be unread too. That takes a few levels.
/// Each takes 4 to 8 KiB of the reader's stack of 2 MiB. A program that writes the
/// records itself could make each ring lead to the next, through all 4096 of them,
/// until the stack overflowed and memlive ended. Past this level, a ring is read when
/// its turn comes.
const MOST_NESTED: usize = 64;

/// The processes refused that a report names, each by its pid and why;
/// the others it counts.
const NAMED: usize = 8;

/// Processes set apart by pid (children not followed, or processes
/// refused), each with when it started, or `None` when no process had its
/// pid then: a later process with its pid is not one of them. The program
/// can name a new process in every record of the agent's memory, so past a
/// limit the processes that are gone, or are others by now, are forgotten: a
/// record of one of them then goes where a record of an unknown process goes,
/// which is nowhere either. The limit is twice what is left after that, and
/// [`SetApart::LIMIT`] at least.
#[derive(Default)]
struct SetApart {
    pids: FastMap<u32, Option<u64>>,
    limit: usize,
}

impl SetApart {
    const LIMIT: usize = 1024;

    fn insert(&mut self, pid: u32, started: Option<u64>) {
        self.pids.insert(pid, started);
        if self.pids.len() > self.limit.max(Self::LIMIT) {
            self.pids.retain(|&pid, started| {
                started.is_some_and(|started| process_state(pid).is_some_and(|(t, _)| t == started))
            });
            self.limit = 2 * self.pids.len();
        }
    }

    fn remove(&mut self, pid: u32) {
        self.pids.remove(&pid);
    }

    fn contains(&self, pid: u32) -> bool {
        self.pids.contains_key(&pid)
    }

    /// Whether `pid` is a process set apart, rather than a later process
    /// with its pid: one gone, or with the same start, when that is known;
    /// otherwise as long as no process has the pid.
    fn holds(&self, pid: u32) -> bool {
        match self.pids.get(&pid) {
            None => false,
            Some(None) => process_state(pid).is_none(),
            Some(Some(started)) => process_state(pid).is_none_or(|(t, _)| t == *started),
        }
    }
}

struct Reader {
    shared: Arc<Shared>,
    /// Set when the [`AgentReader`] is dropped: one last round, then the
    /// thread ends.
    stop: Arc<AtomicBool>,
    /// The processes followed, by pid: the target and its children.
    procs: FastMap<u32, Proc>,
    /// What their Python functions are.
    codes: Arc<Codes>,
    /// Children that are not followed, whose records are dropped.
    ignored: SetApart,
    /// Processes the agent's memory named as children that the kernel did
    /// not confirm (see [`Reader::unconfirmed`]): their records are
    /// dropped and counted lost.
    refused: SetApart,
    /// The first processes refused since the last report, and why, for its
    /// warning ([`NAMED`] at most), and how many more; and the records of
    /// refused processes dropped since.
    refusals: Vec<(u32, String)>,
    more_refusals: u64,
    refused_records: u64,
    /// Who owned the target's files in /proc when reading began (see
    /// [`Kin::owner`]), or will own them once it runs (see [`AgentConfig::user`]).
    owner: Option<u32>,
    /// Where the events of child processes go, when they are followed.
    streams: Option<Arc<dyn crate::Streams>>,
    clock: fn() -> u64,
    times: Times,
    pid: u32,
    started: Instant,
    /// Whether it was said that the agent has not started in the program: while
    /// that ran, and once it had ended.
    warned_absent: bool,
    told_absent: bool,
    /// The agent was loaded into the running program, and whether the program
    /// was found to have executed another without it.
    injected: bool,
    warned_exec: bool,
    /// Counts the pointers to malloc and the like that the running program had
    /// stored itself.
    stored: Option<JoinHandle<Stored>>,
    /// Slots the agent reported it could not redirect, as last
    /// seen: the rise is reported as a loss.
    skipped_seen: u32,
    /// The header's `foreign_slots` when last warned of.
    foreign_seen: u32,
    /// The ring the next round reads first, after the fallback ring: the
    /// one where the last round filled up, or the ring after the one it began
    /// with. The first round begins at the second ring.
    next_ring: u32,
    /// How far past the oldest unread record a round reads, in nanoseconds
    /// (see [`Reader::drain`]).
    window: u64,
    /// The last round stopped short of the present: the next goes on at once.
    behind: bool,
    /// Records read in the current round, against `MAX_BATCH`.
    round: usize,
    /// Records of a process the reader did not know, which went nowhere.
    unknown: u64,
    /// The rings being read, the outermost first: reading a record can
    /// read other rings (see `adopt` and `image`), never one of these,
    /// which their reader reads on once the record is done.
    draining: Vec<u32>,
    /// The program, pinned when collection started (see [`Agent::with_pin`]).
    pin: Option<Arc<mlv_proc::target::Pin>>,
    /// Grace periods, without which the reader never sleeps until a record
    /// comes (see [`Header::sleeping`]).
    grace: Option<Grace>,
    /// How far the reader is in going to sleep until a record comes.
    quiet: Quiet,
    /// The time the readings of mappings at programs' starts may take (see
    /// [`Reading::take`]). The program writes the records of its starts, and
    /// one that writes start after start would otherwise have the reader read
    /// its mappings for each, behind its other records. A start beyond the
    /// share goes without the reading, as the symbolizer's own reading of the
    /// mappings stays.
    start_readings: Share,
    /// Where the processes followed ask to be copied at their exit, unless
    /// nothing is copied.
    places: Option<Places>,
}

/// A share of a thread's time for work that the program can ask for again and
/// again: a tenth of it, and a tenth of a second at once.
pub(crate) struct Share {
    /// Nanoseconds the work may still take: below 0 after a piece that took
    /// more than was left, and refilled as time passes.
    credit_ns: i64,
    /// When it was last refilled.
    at: Instant,
}

impl Share {
    /// The share of the time: one part in this many.
    const SHARE: i64 = 10;
    /// The most the credit holds: a tenth of a second.
    const MOST_NS: i64 = 100_000_000;

    pub(crate) fn new(now: Instant) -> Share {
        Share { credit_ns: Self::MOST_NS, at: now }
    }

    /// Whether a piece of work may start at `now`, the credit refilled first.
    pub(crate) fn allows(&mut self, now: Instant) -> bool {
        let earned = i64::try_from(now.saturating_duration_since(self.at).as_nanos()).unwrap_or(i64::MAX) / Self::SHARE;
        self.credit_ns = self.credit_ns.saturating_add(earned).min(Self::MOST_NS);
        self.at = now;
        self.credit_ns > 0
    }

    /// A piece of work took `took`.
    pub(crate) fn spend(&mut self, took: Duration) {
        self.credit_ns = self.credit_ns.saturating_sub(i64::try_from(took.as_nanos()).unwrap_or(i64::MAX));
    }

    /// The mappings of process `pid`, pinned by `pin`, if the credit allows
    /// reading them now (see [`Reading::take`]).
    fn reading(&mut self, pid: u32, pin: Option<&mlv_proc::target::Pin>) -> Option<Reading> {
        let start = Instant::now();
        if !self.allows(start) {
            return None;
        }
        let reading = Reading::take(pid, pin);
        self.spend(start.elapsed());
        reading
    }
}

/// Why no program is copied when the user asked for that, in the words of
/// [`ExitScan::nothing`].
const SCAN_OFF: &str = "you used --no-leak-scan";

/// Why a child is not: every place is taken.
const NO_PLACE: &str = "memlive follows too many programs at once to copy them all when they exit";

/// Why no program is any more.
const AGENT_STOPPED: &str = "the agent, which stops the program at its exit, had already stopped working";

/// The event that says that no leak scan will be made at the exit, and why.
fn no_scan(ts: u64, why: impl Into<Arc<str>>) -> Event {
    Event::new(ts, Source::Agent, Body::ExitScan(Arc::new(ExitScan::nothing(why))))
}

/// How far the reader is in going to sleep until a record comes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Quiet {
    /// It reads every few milliseconds.
    Reading,
    /// A round read nothing: the reader reads every [`IDLE_SLEEP`], and no
    /// record wakes it, as before it could sleep: a program that writes a
    /// record every few milliseconds keeps it here.
    Idle,
    /// A second round in a row read nothing, or a thread cleared the word
    /// `sleeping` for nothing: the word is set, and the reader goes on
    /// reading every [`IDLE_SLEEP`] until this grace period, after which
    /// every thread sees the word, has ended.
    Settling(u64),
    /// It sleeps until a thread wakes it, or the heartbeat is due.
    Asleep,
}

/// Wakes the reader of `shared`'s rings, if it sleeps on the wake word.
fn wake(shared: &Shared) {
    let wake = &shared.header().wake;
    wake.fetch_add(1, Ordering::Release);
    // SAFETY: a futex wake on a valid, aligned word of the shared mapping.
    unsafe { libc::syscall(libc::SYS_futex, wake.as_ptr(), libc::FUTEX_WAKE, i32::MAX) };
}

/// How long the reader waits for room in a full pipeline once asked to
/// stop: what reads it took nothing for that long, and the drop that waits
/// for the reader must not wait for ever (see [`AgentReader`]).
const STOP_WAIT: Duration = Duration::from_secs(5);

/// Sends `msg`, waiting while the pipeline is full; false if it is gone,
/// or still full [`STOP_WAIT`] after `stop` was set. While it waits, the
/// heartbeat goes on: the program's threads wait for room in their rings
/// only while memlive shows it is there, and a full pipeline is memlive
/// asking them to wait (precision first), not memlive gone.
fn send_waiting(
    tx: &SyncSender<Message>,
    mut msg: Message,
    shared: &Shared,
    clock: fn() -> u64,
    stop: &AtomicBool,
) -> bool {
    let mut stopping: Option<Instant> = None;
    loop {
        match tx.try_send(msg) {
            Ok(()) => return true,
            Err(TrySendError::Disconnected(_)) => return false,
            Err(TrySendError::Full(m)) => {
                msg = m;
                if stop.load(Ordering::Relaxed) && stopping.get_or_insert_with(Instant::now).elapsed() >= STOP_WAIT {
                    return false;
                }
                shared.header().heartbeat_ns.store(clock(), Ordering::Relaxed);
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

/// How long the reader sleeps between rounds at most: a thread whose ring
/// becomes half full wakes it earlier. While nothing arrives, longer.
const SLEEP: Duration = Duration::from_millis(2);
const IDLE_SLEEP: Duration = Duration::from_millis(10);

/// How long the reader sleeps at most once it sleeps until a record comes:
/// its heartbeat must stay well under a second old, or a thread that finds
/// its ring full drops its records rather than wait (see the agent's
/// `write`).
const BEAT: Duration = Duration::from_millis(500);

/// Bounds of the window of time a round reads (see [`Reader::drain`]). The
/// first round reads the widest.
const MIN_WINDOW: u64 = 1_000;
const MAX_WINDOW: u64 = 1_000_000_000;

impl Reader {
    fn run(mut self) {
        let mut last_report = Instant::now();
        loop {
            // The agent stopped by itself: its rings are gone.
            if self.shared.header().detached.load(Ordering::Acquire) == SILENT {
                self.agent_stopped();
                return;
            }
            let stopping = self.stop.load(Ordering::Relaxed);
            let wake = self.shared.header().wake.load(Ordering::Acquire);
            self.shared.header().heartbeat_ns.store((self.clock)(), Ordering::Relaxed);
            self.round = 0;
            let records = self.drain();
            self.take_copies();
            let more = self.behind;
            if stopping || last_report.elapsed() >= Duration::from_secs(1) {
                last_report = Instant::now();
                self.report();
                self.reap();
            }
            if !self.send(stopping) {
                return;
            }
            if stopping {
                return;
            }
            if !more {
                let timeout = self.settle(records);
                self.sleep(wake, timeout);
            }
        }
    }

    /// After a round that read `records` and did not stop short: how long
    /// to sleep at most. A round that read nothing leaves the reader at its
    /// idle pace; a second one in a row sets the word `sleeping` and asks for
    /// a grace period, after which every thread that writes a record sees
    /// the word and wakes the reader. So a program that writes a record every
    /// few milliseconds wakes no one, and the reader keeps the pace it
    /// always had; one that rests for a whole idle round wakes it with its
    /// next record. Until the period has ended, the reader goes on reading
    /// at its idle pace; then it looks whether a record came that the last
    /// round missed, and sleeps.
    fn settle(&mut self, records: usize) -> Duration {
        if records > 0 {
            self.awake();
            return SLEEP;
        }
        let Some(grace) = &self.grace else { return IDLE_SLEEP };
        let sleeping = &self.shared.header().sleeping;
        match self.quiet {
            Quiet::Reading => {
                self.quiet = Quiet::Idle;
                IDLE_SLEEP
            }
            Quiet::Idle => {
                sleeping.store(1, Ordering::Relaxed);
                self.quiet = Quiet::Settling(grace.ask());
                IDLE_SLEEP
            }
            // A thread cleared the word and woke the reader, yet this round
            // read nothing: the thread was held up between a record an
            // earlier round read and its look at the word. Set again, the
            // word is trusted after another grace period.
            Quiet::Settling(_) | Quiet::Asleep if sleeping.load(Ordering::Relaxed) == 0 => {
                sleeping.store(1, Ordering::Relaxed);
                self.quiet = Quiet::Settling(grace.ask());
                IDLE_SLEEP
            }
            Quiet::Settling(n) if grace.ended(n) => {
                if self.waiting() {
                    return Duration::ZERO;
                }
                self.quiet = Quiet::Asleep;
                BEAT
            }
            Quiet::Settling(_) => IDLE_SLEEP,
            Quiet::Asleep => BEAT,
        }
    }

    /// The reader reads every few milliseconds again: the word `sleeping`
    /// is cleared if it was set, unless the thread that woke it cleared it
    /// already.
    fn awake(&mut self) {
        if matches!(self.quiet, Quiet::Settling(_) | Quiet::Asleep) {
            self.shared.header().sleeping.store(0, Ordering::Relaxed);
        }
        self.quiet = Quiet::Reading;
    }

    /// Whether a ring holds bytes not read yet, as [`Reader::drain`] reads
    /// them: any ring but one two writers wrote.
    fn waiting(&self) -> bool {
        let slots = self.shared.slots();
        std::iter::once(slots).chain(0..self.used()).any(|i| {
            let r = self.shared.ring(i);
            r.tail.load(Ordering::Relaxed) < r.head.load(Ordering::Acquire) && !broken(&self.shared, i)
        })
    }

    /// The agent stopped by itself, memlive's heartbeat having stood still
    /// for [`SILENT_NS`]: memlive was stopped, or starved of processor time.
    /// Calls pass straight on in the program since, and the rings' pages, with
    /// what they held, went back to the system. Reports the losses that the
    /// header and the reader keep, as the report of each second does
    /// ([`Reader::report_losses`]), sends what was read before, then the losses
    /// the agent left in the header (records never read, and drops not reported
    /// yet), and says that allocations are no longer traced.
    fn agent_stopped(&mut self) {
        // Report what the next report would have said first, or it is lost:
        // up to a second of records of unknown processes, slots sealed, and
        // processes refused.
        self.report_losses();
        let ts = (self.clock)();
        self.procs.values_mut().for_each(|p| p.held.push(no_scan(ts, AGENT_STOPPED)));
        self.send(true);
        let h = self.shared.header();
        let (unread, ring_lost) = (h.unread.load(Ordering::Relaxed), h.ring_lost.load(Ordering::Relaxed));
        // Drops reported so far that the rings in use still counted.
        let reported: i128 = self.procs.values().map(|p| p.reported_lost as i128 - p.retired.lost as i128).sum();
        // The header is the program's to write: the count saturates rather than
        // wrapping to a small one.
        let count = u64::try_from((unread as i128 + ring_lost as i128 - reported).max(0)).unwrap_or(u64::MAX);
        let (clock, shared, stop) = (self.clock, self.shared.clone(), self.stop.clone());
        let Some(p) = self.procs.get_mut(&self.pid) else { return };
        if count > 0 {
            p.reported_lost = p.reported_lost.saturating_add(count);
            let lost = vec![Event::new(clock(), Source::Agent, Body::Lost { loss: Loss::AgentStopped, count })];
            send_waiting(&p.tx, Message::Events(lost), &shared, clock, &stop);
        }
        let warning = format!(
            "the agent stopped recording by itself, because memlive had not read anything for over {} s (it was \
             stopped, or did not get enough CPU time). {count} allocator calls were lost, and allocations are no \
             longer traced",
            SILENT_NS / 1_000_000_000
        );
        send_waiting(&p.tx, Message::warning(clock(), Collector::Agent, warning), &shared, clock, &stop);
    }

    /// Sends what each process has read, up to the oldest record still
    /// unread in one of its rings (everything when `all`), the target's
    /// first; false once the target's pipeline is gone. Waits while a
    /// pipeline is full: the rings then fill up, and the program's threads
    /// wait in turn. A child whose stream is gone (its session was closed,
    /// or never opened) is no longer followed.
    fn send(&mut self, all: bool) -> bool {
        let mut pids: Vec<u32> = self.procs.keys().copied().collect();
        pids.sort_unstable_by_key(|&p| p != self.pid);
        for pid in pids {
            let horizon = if all { None } else { self.horizon(pid) };
            let p = self.procs.get_mut(&pid).expect("listed");
            p.translator.send_names(horizon);
            // Usually everything held is before the horizon: then it all
            // goes, and the list keeps room for the next round's events
            // (new lists every round cost page faults at this rate).
            let ready: Vec<Event> = match horizon {
                Some(h) if p.held.iter().any(|e| e.ts_ns >= h) => p.held.extract_if(.., |e| e.ts_ns < h).collect(),
                _ => {
                    let room = p.held.capacity();
                    std::mem::replace(&mut p.held, Vec::with_capacity(room))
                }
            };
            if ready.is_empty() || send_waiting(&p.tx, Message::Events(ready), &self.shared, self.clock, &self.stop) {
                continue;
            }
            if pid == self.pid {
                return false;
            }
            self.unfollow(pid);
        }
        true
    }

    /// Puts what the copies made at programs' exits came to among the events
    /// of each, which wait for the records older than them.
    fn take_copies(&mut self) {
        for (pid, event) in self.places.as_ref().map(Places::take).unwrap_or_default() {
            if let Some(p) = self.procs.get_mut(&pid) {
                p.held.push(event);
            }
        }
    }

    /// Child `pid`, whose first record is being handled, may ask to be copied
    /// at its exit from now on: it waits there for that record first. The
    /// event says why not, or that nothing is copied.
    fn follow_to_exit(&mut self, pid: u32, pin: Option<Arc<mlv_proc::target::Pin>>) -> Option<Event> {
        let why = match &self.places {
            Some(places) if places.follow(pid, pin, false) => return None,
            Some(_) => NO_PLACE,
            None => SCAN_OFF,
        };
        Some(no_scan((self.clock)(), why))
    }

    /// Stops following child `pid`: its events go nowhere from now on, and
    /// its symbolizer stops in the background, once it has named every stack
    /// (it may wait for room in the child's stream).
    fn unfollow(&mut self, pid: u32) {
        if let Some(places) = &self.places {
            places.leave(pid);
        }
        let mut started = None;
        if let Some(mut p) = self.procs.remove(&pid) {
            started = p.started;
            // The stacks read in this round, for whose names nobody has asked yet.
            p.translator.send_names(None);
            if let Some(symbols) = p.symbols.take() {
                let _ = thread::Builder::new().name("mlv-symbols-end".into()).spawn(move || drop(symbols));
            }
        }
        self.ignored.insert(pid, started);
    }

    /// Drops the records of `pid` from now on: a child not followed.
    fn ignore(&mut self, pid: u32) {
        self.ignored.insert(pid, process_state(pid).map(|(t, _)| t));
    }

    /// Sleeps for `timeout`, or until a thread bumps the wake word past
    /// `seen` (at once if it already has).
    fn sleep(&self, seen: u32, timeout: Duration) {
        if timeout.is_zero() {
            return;
        }
        let wake = &self.shared.header().wake;
        let ts = libc::timespec { tv_sec: 0, tv_nsec: timeout.as_nanos() as libc::c_long };
        // SAFETY: a futex wait on a valid, aligned word of the shared
        // mapping; it returns at once if the word no longer holds `seen`.
        unsafe { libc::syscall(libc::SYS_futex, wake.as_ptr(), libc::FUTEX_WAIT, seen, &ts) };
    }

    fn used(&self) -> u32 {
        self.shared.header().slots_used.load(Ordering::Acquire).min(self.shared.slots())
    }

    /// Reads the rings, the oldest records first; returns the number of
    /// records read.
    ///
    /// A round reads every ring up to the same time: the time of the oldest
    /// unread record, and [`Reader::window`] past it. So a ring is read as far
    /// as the others whatever its size and however full, and the events held
    /// back for their order (see [`Reader::horizon`]) are about one round's.
    /// The fallback ring comes first, then the threads' rings from
    /// [`Reader::next_ring`].
    ///
    /// A round reads `MAX_BATCH` records at most. One that fills up before
    /// its window's end halves the window, and the next round begins where it
    /// stopped. One that reads little doubles it. A round whose window ends
    /// before the round began leaves records behind, and the next one comes
    /// at once.
    fn drain(&mut self) -> usize {
        let used = self.used();
        let slots = self.shared.slots();
        let now = (self.clock)();
        let first = if used == 0 { 0 } else { self.next_ring % used };
        let order = std::iter::once(slots).chain(first..used).chain(0..first);
        let oldest = order.clone().filter_map(|i| self.next_record(i)).map(|(h, _)| stamp(&h)).min();
        let end = oldest.map_or(u64::MAX, |t| t.saturating_add(self.window));
        let mut records = 0;
        let mut filled = None;
        for i in order {
            records += self.drain_ring_before(i, mlv_core::MAX_BATCH, end);
            if i < slots {
                let r = self.shared.ring(i);
                // The state first: once its thread retired the ring, the head
                // it reads is the last.
                let retired = r.state.load(Ordering::Acquire) == RING_RETIRED;
                if retired && r.tail.load(Ordering::Relaxed) == r.head.load(Ordering::Acquire) {
                    self.recycle(i);
                }
            }
            if self.round >= mlv_core::MAX_BATCH {
                filled = Some(i);
                break;
            }
        }
        match filled {
            Some(i) => {
                self.next_ring = if i == slots { first } else { i };
                self.window = (self.window / 2).max(MIN_WINDOW);
            }
            None => {
                self.next_ring = if used == 0 { 0 } else { (first + 1) % used };
                if records < mlv_core::MAX_BATCH / 4 && end < now {
                    self.window = (self.window * 2).min(MAX_WINDOW);
                }
            }
        }
        self.behind = filled.is_some() || end < now;
        records
    }

    /// The time of the oldest record of process `pid` that is still unread
    /// in one of its rings or in the shared fallback ring, or `None` if
    /// those were read to their end.
    ///
    /// Each ring holds one thread's calls in their order, but the rings are
    /// read one after another. A round that fills up stops before the last
    /// rings, whose records can be older than those read: by as much as a
    /// ring holds, far longer than the sequencer's window. A block another
    /// thread freed would then be freed before its allocation arrived. So a
    /// process's events newer than its oldest unread record wait here until
    /// that ring has been read up to them.
    fn horizon(&self, pid: u32) -> Option<u64> {
        let slots = self.shared.slots();
        let own = (0..self.used()).filter(|&i| self.shared.ring(i).pid.load(Ordering::Relaxed) == pid);
        own.chain(std::iter::once(slots)).filter_map(|i| self.next_record(i)).map(|(h, _)| stamp(&h)).min()
    }

    /// The first unread record of ring `i`, and its length; none in a ring
    /// two writers wrote, which is not read, nor where the bytes are no
    /// record (see [`Reader::drain_ring`]).
    fn next_record(&self, i: u32) -> Option<(RecordHeader, usize)> {
        let r = self.shared.ring(i);
        let tail = r.tail.load(Ordering::Relaxed);
        if tail >= r.head.load(Ordering::Acquire) || broken(&self.shared, i) {
            return None;
        }
        let mut raw = [0u8; RECORD_HEADER_BYTES];
        self.shared.read(i, tail, &mut raw);
        // SAFETY: RecordHeader is plain integers; any bytes are valid.
        let mut h: RecordHeader = unsafe { std::ptr::read_unaligned(raw.as_ptr().cast()) };
        self.times.correct(&mut h);
        record_len(&h).map(|len| (h, len as usize))
    }

    /// Gives a ring whose thread is gone back to the pool, its counters to
    /// its process.
    fn recycle(&mut self, i: u32) {
        let shared = self.shared.clone();
        let r = shared.ring(i);
        if let Some(p) = self.procs.get_mut(&r.pid.load(Ordering::Relaxed)) {
            p.retired.add_ring(r);
        }
        let counts = [&r.calls, &r.lost, &r.sampled, &r.sampled_ns, &r.blocked_ns, &r.read];
        for c in counts.into_iter().chain([&r.head, &r.tail, &r.handled]) {
            c.store(0, Ordering::Relaxed);
        }
        r.tid.store(0, Ordering::Relaxed);
        r.pid.store(0, Ordering::Relaxed);
        self.times.starts_over(i);
        r.state.store(RING_FREE, Ordering::Release);
        // The next thread to start looks for a free ring from here: the
        // rings in use stay at the start of the file, where the reader reads.
        shared.header().free_hint.fetch_min(i, Ordering::Relaxed);
    }

    /// Reads ring `i` until the round holds `quota` records, or the ring is
    /// read to its end, a ring's size at most: a writer that keeps writing,
    /// or sets the tail back, cannot hold the reader in one ring.
    ///
    /// The program can write anything into its rings: a record that is none, or
    /// a head and tail no writer leaves, are damage, counted as a lost record
    /// while what the ring holds is skipped; a ring two writers wrote is not
    /// read at all, and what it holds is counted as lost.
    fn drain_ring(&mut self, i: u32, quota: usize) -> usize {
        self.drain_ring_before(i, quota, u64::MAX)
    }

    /// As [`Reader::drain_ring`], stopping at the first record made at
    /// `before` or later, which stays unread.
    fn drain_ring_before(&mut self, i: u32, quota: usize, before: u64) -> usize {
        let shared = self.shared.clone();
        let size = shared.size(i);
        let r = shared.ring(i);
        if self.draining.contains(&i) || self.draining.len() == MOST_NESTED {
            return 0;
        }
        if broken(&shared, i) {
            self.discard(i);
            return 0;
        }
        self.draining.push(i);
        let (mut records, mut read) = (0, 0u64);
        let mut raw = [0u8; RECORD_HEADER_BYTES + MAX_FRAMES * 8];
        // One array holds each record's frames in turn: only a record's own
        // are read back, so it needs no zeroing between records.
        let mut stack = [0u64; MAX_FRAMES];
        // The writer moves the head with each record, from another core: a
        // load of it can wait for that cache line. It is loaded again only
        // once the records it showed are read, and what the writer added
        // since is still read in this round, a ring's size at most.
        let mut head = r.head.load(Ordering::Acquire);
        while self.round < quota && read < size {
            let tail = r.tail.load(Ordering::Relaxed);
            if tail == head {
                head = r.head.load(Ordering::Acquire);
                if tail == head {
                    break;
                }
            }
            shared.read(i, tail, &mut raw[..RECORD_HEADER_BYTES]);
            // SAFETY: RecordHeader is plain integers; any bytes are valid.
            let mut h: RecordHeader = unsafe { std::ptr::read_unaligned(raw.as_ptr().cast()) };
            if matches!(h.kind as u32, kind::FORK | kind::IMAGE) {
                self.times.started(h.pid, i, tail);
            }
            self.times.correct(&mut h);
            let frames = h.nframes as usize;
            // Annotations and names carry text after their frames.
            let text = h.payload as usize;
            // A writer leaves at most a ring's size unread, and moves the
            // head only forward, past whole records.
            let Some(len) = record_len(&h).filter(|&len| tail < head && head - tail <= size && len <= head - tail)
            else {
                // Cannot happen with a well-behaved program; if it scribbled
                // over the ring, skip what is there rather than misread it.
                r.tail.store(head, Ordering::Release);
                self.lose(r.pid.load(Ordering::Relaxed), Loss::AgentDamaged, 1);
                break;
            };
            if stamp(&h) >= before {
                break;
            }
            let len = len as usize;
            shared.read(i, tail + RECORD_HEADER_BYTES as u64, &mut raw[RECORD_HEADER_BYTES..len]);
            // The record is consumed before it is translated: translating
            // may read other rings (see `adopt` and `image`).
            r.tail.store(tail + len as u64, Ordering::Release);
            count_read(r, 1);
            for (k, f) in stack[..frames].iter_mut().enumerate() {
                let at = RECORD_HEADER_BYTES + k * 8;
                *f = u64::from_ne_bytes(raw[at..at + 8].try_into().expect("8 bytes"));
            }
            // After the frames: text for annotations and names.
            let at = RECORD_HEADER_BYTES + frames * 8;
            let text = &raw[at..at + text];
            if h.kind as u32 == kind::PYTHON_CODE {
                self.codes.take(h.args[0], h.args[1], h.args[2], text);
            } else {
                self.translate(i, &h, &stack[..frames], &String::from_utf8_lossy(text));
            }
            self.round += 1;
            records += 1;
            read += len as u64;
        }
        self.draining.pop();
        // What was read is handled now: a program that waits at its exit
        // for its first record to be handled goes on. Only the reader writes
        // the word, and only when it changes.
        let handled = r.tail.load(Ordering::Relaxed);
        let moved = r.handled.load(Ordering::Relaxed) != handled;
        if moved {
            r.handled.store(handled, Ordering::Release);
        }
        if records > 0 || moved {
            wake_writer(r);
        }
        records
    }

    /// Skips what ring `i` holds unread, a ring two writers wrote (see
    /// [`RING_BROKEN`]): its records may mix both writers' bytes, or be one
    /// process's under the other's name. They are counted as lost, as many
    /// as their lengths make out, and one for bytes that are no record.
    fn discard(&mut self, i: u32) {
        let shared = self.shared.clone();
        let r = shared.ring(i);
        let head = r.head.load(Ordering::Acquire);
        let tail = r.tail.load(Ordering::Relaxed);
        if tail == head {
            return;
        }
        let end = head.min(tail.saturating_add(shared.size(i)));
        let (mut pos, mut lost) = (tail, 0);
        while pos < end {
            lost += 1;
            let mut raw = [0u8; RECORD_HEADER_BYTES];
            shared.read(i, pos, &mut raw);
            // SAFETY: RecordHeader is plain integers; any bytes are valid.
            let h: RecordHeader = unsafe { std::ptr::read_unaligned(raw.as_ptr().cast()) };
            match record_len(&h) {
                Some(len) if len <= end - pos => pos += len,
                _ => break,
            }
        }
        r.tail.store(head, Ordering::Release);
        count_read(r, lost);
        r.handled.store(head, Ordering::Release);
        wake_writer(r);
        self.lose(r.pid.load(Ordering::Relaxed), Loss::AgentBroken, lost.max(1));
    }

    /// Counts `count` records lost as `loss` (damage in a ring, or a ring
    /// two writers wrote): process `pid`'s, as the ring says, or the
    /// target's when the reader does not know it.
    fn lose(&mut self, pid: u32, loss: Loss, count: u64) {
        let pid = if self.procs.contains_key(&pid) { pid } else { self.pid };
        if let Some(p) = self.procs.get_mut(&pid) {
            let n = if loss == Loss::AgentBroken { &mut p.broken } else { &mut p.damaged };
            *n = n.saturating_add(count);
        }
    }

    /// Reads every ring of process `pid` but `skip`, and the fallback ring
    /// unless it is `skip`, up to the first record made at `before` or later;
    /// but not a ring being read already (see [`Reader::draining`]): the
    /// program can write records that make each ring read lead to the next,
    /// which read one inside another without end until memlive's stack
    /// overflowed.
    fn drain_rings_of(&mut self, pid: u32, skip: u32, before: u64) {
        let slots = self.shared.slots();
        for i in (0..self.used()).chain(std::iter::once(slots)).filter(|&i| i != skip) {
            if i == slots || self.shared.ring(i).pid.load(Ordering::Relaxed) == pid {
                self.drain_ring_before(i, usize::MAX, before);
            }
        }
    }

    /// A record of a process the reader does not know: its first record,
    /// which says it was forked or started a program, is the next unread
    /// one of one of its rings, which the reader has not reached yet in
    /// this round. Reads that one now, unless its ring is being read
    /// already; true if the process is followed.
    fn adopt(&mut self, pid: u32, skip: u32) -> bool {
        let slots = self.shared.slots();
        let rings =
            (0..self.used()).chain(std::iter::once(slots)).filter(|&i| i != skip && !self.draining.contains(&i));
        let first = rings.into_iter().find(|&i| {
            (i == slots || self.shared.ring(i).pid.load(Ordering::Relaxed) == pid)
                && self
                    .next_record(i)
                    .is_some_and(|(h, _)| h.pid == pid && matches!(h.kind as u32, kind::FORK | kind::IMAGE))
        });
        let Some(i) = first else { return false };
        // Exactly that record.
        self.drain_ring(i, self.round + 1);
        self.procs.contains_key(&pid)
    }

    /// Reads the first records of the children that processes which `ended` have left
    /// behind. A child starts as a copy of its parent, so this comes before the parent
    /// is let go.
    fn adopt_children_of(&mut self, ended: &[u32]) {
        for i in (0..self.used()).chain(std::iter::once(self.shared.slots())) {
            let first = self.next_record(i).filter(|(h, _)| matches!(h.kind as u32, kind::FORK | kind::IMAGE));
            if first.is_some_and(|(h, _)| ended.contains(&(h.args[1] as u32))) {
                self.drain_ring(i, self.round + 1);
            }
        }
    }

    /// Turns one record into events.
    fn translate(&mut self, ring: u32, h: &RecordHeader, frames: &[u64], text: &str) {
        let pid = h.pid;
        match h.kind as u32 {
            kind::FORK => return self.forked(ring, h, text),
            kind::IMAGE => return self.image(ring, h, text),
            _ => {}
        }
        if !self.procs.contains_key(&pid) {
            if self.is_refused(pid) {
                self.refused_records += 1;
                return;
            }
            if self.ignored.contains(pid) {
                return;
            }
            if !self.adopt(pid, ring) {
                if self.is_refused(pid) {
                    self.refused_records += 1;
                } else {
                    self.unknown += 1;
                }
                return;
            }
        }
        let Some(p) = self.procs.get_mut(&pid) else { return };
        let batch = &mut p.held;
        match h.kind as u32 {
            kind::ALLOC => p.translator.translate_alloc_parts(
                h.func as u32,
                h.tid,
                h.entry_ns,
                h.ts_ns,
                h.args,
                h.ret,
                frames,
                batch,
            ),
            kind::FREE => {
                // With FLAG_FREE_STACKS the agent sends the free's stack.
                let stack = p.translator.intern(frames, h.entry_ns, batch);
                let body = Body::Free { addr: h.args[0], size: glibc_usable_size(h.args[1]), stack };
                batch.push(Event { ts_ns: h.entry_ns, tid: h.tid, src: Source::Agent, body });
            }
            // The annotation API.
            kind::POOL_ALLOC => {
                let stack = p.translator.intern(frames, h.ts_ns, batch);
                let body = Body::PoolAlloc { pool: text.into(), addr: h.args[0], size: h.args[1], stack };
                batch.push(Event { ts_ns: h.ts_ns, tid: h.tid, src: Source::Agent, body });
            }
            kind::POOL_FREE => {
                let body = Body::PoolFree { pool: text.into(), addr: h.args[0] };
                batch.push(Event { ts_ns: h.ts_ns, tid: h.tid, src: Source::Agent, body });
            }
            kind::MARK => {
                let body = Body::Mark { label: text.into() };
                batch.push(Event { ts_ns: h.ts_ns, tid: h.tid, src: Source::Agent, body });
            }
            // Threads the program started with pthread_create.
            kind::TASK_NEW => {
                let body = Body::ThreadStart { tid: h.args[0] as u32, name: text.into() };
                batch.push(Event { ts_ns: h.ts_ns, tid: h.tid, src: Source::Agent, body });
            }
            kind::TASK_EXIT => {
                let body = Body::ThreadExit { tid: h.args[0] as u32 };
                batch.push(Event { ts_ns: h.ts_ns, tid: h.tid, src: Source::Agent, body });
            }
            // Changes of the address space, unpacked into the kernel side's
            // arguments.
            kind::MMAP | kind::MUNMAP | kind::MREMAP | kind::MPROTECT | kind::BRK | kind::MADVISE => {
                let a = h.args;
                let args = match h.kind as u32 {
                    kind::MMAP => [h.ret, a[0], h.func as u64, a[1] & 0xffff_ffff, a[1] >> 32, a[2]],
                    _ => [a[0], a[1], a[2], 0, 0, 0],
                };
                let r = Record {
                    kind: h.kind as u32,
                    tid: h.tid,
                    tgid: pid,
                    flags: 0,
                    entry_ns: h.entry_ns,
                    ts_ns: h.ts_ns,
                    args,
                    ret: h.ret as i64,
                };
                p.translator.translate_with_stack(&r, frames, batch);
            }
            _ => {}
        }
    }

    /// A child was forked (its first record): its parent's stream reports
    /// it, and when children are followed and its parent is, it gets a
    /// stream of its own, and a translator that starts as a copy of its
    /// parent's.
    fn forked(&mut self, ring: u32, h: &RecordHeader, name: &str) {
        let (child, parent, forking) = (h.args[0] as u32, h.args[1] as u32, h.args[2] as u32);
        // A fork makes a new process, also where an earlier one had its pid.
        self.ignored.remove(child);
        // What the parent wrote before the fork comes first. The rings are read in
        // turn, and the child's can come before its parent's. The copy of the parent's
        // translator would then lack the latest stacks, which blocks of the child have.
        self.drain_rings_of(parent, ring, h.ts_ns);
        if self.procs.contains_key(&child) {
            return;
        }
        if self.is_refused(parent) {
            return self.refuse(child, format!("memlive did not follow its parent, process {parent}, either"));
        }
        if !self.procs.contains_key(&parent) {
            return self.ignore(child);
        }
        if let Some(why) = self.unconfirmed(child, parent, h.pid) {
            return self.refuse(child, why);
        }
        self.refused.remove(child);
        let started = process_state(child).map(|(t, _)| t);
        // The agent did not see a child being made that a system call made. This is
        // its first call, and its copy of the memory is older. The kernel says when it
        // started, to the clock tick.
        let forked_ns = match started {
            Some(ticks) if h.func != 0 => started_by(ticks).min(h.ts_ns),
            _ => h.ts_ns,
        };
        let Some(p) = self.procs.get_mut(&parent) else { return };
        let fork = Body::Fork { child, name: name.into() };
        p.held.push(Event { ts_ns: forked_ns, tid: forking, src: Source::Agent, body: fork });
        let Some(tx) = self.streams.as_ref().and_then(|s| s.open(parent, child, true, Source::Agent)) else {
            self.ignore(child);
            return;
        };
        // Its mappings, read now: the child may end at once, and waits at
        // its exit only until this record is handled.
        let pin = mlv_proc::target::Pin::new(child).ok().map(Arc::new);
        let reading = self.start_readings.reading(child, pin.as_deref());
        let symbols = Symbols::spawn(child, pin.clone(), tx.clone(), self.clock, Source::Agent, self.codes.clone());
        let id = self.procs[&parent].id;
        let translator = self.procs[&parent].translator.fork(h.ts_ns, Some(symbols.asker()), id, reading);
        let mut p = Proc::new(tx, translator, Some(symbols), started, pin.clone());
        p.id = id;
        if h.func != 0 {
            // Its parent may have freed blocks since then that the child has.
            p.held.push(Event::new(h.ts_ns, Source::Agent, Body::HeapTraced { from_start: false }));
        }
        p.held.extend(self.follow_to_exit(child, pin));
        self.procs.insert(child, p);
    }

    /// A process started a program with the agent loaded: the target's
    /// start; a followed process that executed another program, whose
    /// heap starts over, traced from its first block, and whose addresses
    /// hold other code; or a child that started a program of its own,
    /// followed as a new process.
    fn image(&mut self, ring: u32, h: &RecordHeader, name: &str) {
        let (pid, parent) = (h.args[0] as u32, h.args[1] as u32);
        // Who the program is: its vDSO's address and its executable's inode.
        let id = Identity { vdso: h.args[2], exe_inode: h.ret };
        let id = (id != Identity::default()).then_some(id);
        if self.procs.contains_key(&pid) {
            // What the process wrote before this program started comes
            // first: the records of the program it replaced, and the record
            // saying when that one started, which the rings read in turn may
            // hold unread. Counted after this one, that start would be taken
            // for the exec, and the heap started over before the replaced
            // program's blocks, which would then stay live.
            self.drain_rings_of(pid, ring, h.ts_ns);
            let Some(p) = self.procs.get_mut(&pid) else { return };
            p.images += 1;
            p.id = id;
            // Its mappings, read now: the program may end at once, and
            // waits at its exit only until this record is handled.
            let reading = self.start_readings.reading(pid, p.pin.as_deref());
            p.translator.program_started(h.ts_ns, id, reading);
            if pid == self.pid && p.images == 1 {
                return;
            }
            p.held.push(Event::new(h.ts_ns, Source::Agent, Body::HeapTraced { from_start: true }));
            return;
        }
        if self.ignored.holds(pid) {
            return;
        }
        self.ignored.remove(pid);
        // Its parent's first record can be unread, as in `forked`.
        self.drain_rings_of(parent, ring, h.ts_ns);
        if self.is_refused(parent) {
            return self.refuse(pid, format!("memlive did not follow its parent, process {parent}, either"));
        }
        if !self.procs.contains_key(&parent) {
            return self.ignore(pid);
        }
        if let Some(why) = self.unconfirmed(pid, parent, h.pid) {
            return self.refuse(pid, why);
        }
        self.refused.remove(pid);
        let Some(p) = self.procs.get_mut(&parent) else { return };
        p.held.push(Event::new(h.ts_ns, Source::Agent, Body::Fork { child: pid, name: name.into() }));
        let Some(tx) = self.streams.as_ref().and_then(|s| s.open(parent, pid, false, Source::Agent)) else {
            self.ignore(pid);
            return;
        };
        let pin = mlv_proc::target::Pin::new(pid).ok().map(Arc::new);
        let reading = self.start_readings.reading(pid, pin.as_deref());
        let symbols = Symbols::spawn(pid, pin.clone(), tx.clone(), self.clock, Source::Agent, self.codes.clone());
        let mut translator = Translator::new(None, crate::resolve_fd)
            .with_source(Source::Agent)
            .with_cap(self.shared.cap as usize)
            .with_symbolizer(symbols.asker());
        translator.program_started(h.ts_ns, id, reading);
        let started = process_state(pid).map(|(t, _)| t);
        let mut p = Proc::new(tx, translator, Some(symbols), started, pin.clone());
        p.images = 1;
        p.id = id;
        p.held.push(Event::new(h.ts_ns, Source::Agent, Body::HeapTraced { from_start: true }));
        p.held.extend(self.follow_to_exit(pid, pin));
        self.procs.insert(pid, p);
    }

    /// Why process `child`, which a record of the agent's memory says
    /// process `parent` forked or started, and which process `writer` wrote,
    /// is not to be followed; `None` if the kernel confirms it as the
    /// program's. Following a process means reading its files in /proc and the
    /// files it maps, and stopping its threads to read its memory when asked,
    /// as memlive, which may be root; and the memory is the program's to
    /// write, so a record could name the init process, a process of another
    /// user or one that started before the program. A child is confirmed when
    /// the record names it as its writer (a field the program can write as it
    /// likes: this keeps out only records not written as the agent writes them,
    /// and against a forged one what follows is what holds); it still exists (a
    /// zombie too); its parent in the kernel's eyes is `parent`, which memlive
    /// follows and which still runs as the process followed; it started after
    /// the agent's memory was made, as every process the agent reports since
    /// does; and its files in /proc are owned as the target's were when reading
    /// began, unless the target's were root's. That owner is the process's
    /// effective user while that user may read it, and root once it may not (it
    /// executed a setuid program, say): memlive never follows a process its
    /// program could not read itself.
    ///
    /// The kernel gives a child another parent once its own has ended. A program that
    /// becomes a daemon ends right after the fork, before memlive reads the child's
    /// first record. Such a child is confirmed by the agent's memory: a process gets
    /// that from its parent. The program could also hand the memory's descriptor to
    /// another process. That one would still have to be of the same user, to have
    /// started after the memory was made, and to have taken the descriptor.
    fn unconfirmed(&self, child: u32, parent: u32, writer: u32) -> Option<String> {
        if writer != child {
            return Some(format!("the record about it comes from process {writer}"));
        }
        let Some(kin) = kin(child) else { return Some("there is no such process".into()) };
        // The parent may have ended just now, after the kernel still named it.
        let orphan = kin.parent != parent || !self.alive(parent);
        if orphan && !self.shared.is_shared_with(child) {
            return Some(match kin.parent {
                now if now == parent => format!("memlive does not follow its parent, process {parent}"),
                now => format!("its parent is process {now}, not {parent}"),
            });
        }
        if kin.started < self.shared.made {
            return Some("it started before the program's agent".into());
        }
        match (self.owner, kin.owner) {
            (Some(0), _) => None,
            (Some(program), Some(owner)) if owner == program => None,
            (Some(program), Some(owner)) => Some(format!(
                "it belongs to user {owner}, but the program belongs to \
                                                          user {program}"
            )),
            _ => Some("memlive does not know who owns it".into()),
        }
    }

    /// Follows process `pid` not, for `why`: its records, this one first,
    /// are dropped and counted lost.
    fn refuse(&mut self, pid: u32, why: String) {
        self.refused.insert(pid, process_state(pid).map(|(t, _)| t));
        self.refused_records += 1;
        if self.refusals.len() < NAMED {
            self.refusals.push((pid, why));
        } else {
            self.more_refusals += 1;
        }
    }

    /// Whether `pid` is a process refused, rather than a later process
    /// with its pid.
    fn is_refused(&self, pid: u32) -> bool {
        self.refused.holds(pid)
    }

    /// Whether `pid` still runs, as the process followed under that pid.
    fn alive(&self, pid: u32) -> bool {
        match (process_state(pid), self.procs.get(&pid).and_then(|p| p.started)) {
            (Some((started, running)), Some(known)) => running && started == known,
            (Some((_, running)), None) => running,
            (None, _) => false,
        }
    }

    /// Gives back the rings of processes that ended: a process that exits
    /// runs no thread's destructors, so its threads never give their rings
    /// back. A followed child that ended, with its rings read, is no longer
    /// followed: its stream ends once its other collectors stop.
    fn reap(&mut self) {
        self.check_exec();
        let mut dead: HashSet<u32> = HashSet::new();
        for i in 0..self.used() {
            let r = self.shared.ring(i);
            let pid = r.pid.load(Ordering::Relaxed);
            if pid == 0 || pid == self.pid || r.state.load(Ordering::Acquire) == RING_FREE {
                continue;
            }
            if dead.contains(&pid) || !self.alive(pid) {
                dead.insert(pid);
                self.drain_ring(i, usize::MAX);
                // A ring two writers wrote is never given out again: the
                // other writer may live on.
                if !broken(&self.shared, i) {
                    self.recycle(i);
                }
            }
        }
        let gone: Vec<u32> =
            self.procs.keys().copied().filter(|&p| p != self.pid && (dead.contains(&p) || !self.alive(p))).collect();
        if !gone.is_empty() {
            self.adopt_children_of(&gone);
        }
        // What a copy at its exit came to is there before a process goes on.
        self.take_copies();
        for pid in gone {
            // Its rings were given back above: their counters are in its
            // record now, with what it cost and lost since the last report.
            self.report_costs(pid);
            let p = self.procs.get_mut(&pid).expect("listed");
            let rest = std::mem::take(&mut p.held);
            if !rest.is_empty() {
                send_waiting(&p.tx, Message::Events(rest), &self.shared, self.clock, &self.stop);
            }
            self.unfollow(pid);
        }
    }

    /// Loaded into the running program, the agent leaves with the program's
    /// image: a program the target executes gets it through the agent's
    /// exec wrappers, which preload it, but not through the `execl` forms,
    /// with an environment that drops it, or when it is setuid. Then the
    /// rings are no longer mapped there, which the reader says once.
    /// Nothing is read once the program has ended: its pid may name another
    /// process by then, which its pin tells, or else its start time; and what
    /// was read is the program's only if it had not ended when reading was
    /// over.
    fn check_exec(&mut self) {
        let ended = |r: &Reader| r.pin.as_deref().is_some_and(mlv_proc::target::Pin::ended) || !r.alive(r.pid);
        if !self.injected || self.warned_exec || ended(&*self) {
            return;
        }
        // Through a thread that shows the memory: the main thread's maps
        // are empty once it has exited while others run on. Empty maps
        // tell no exec, which leaves the new program's: the process is
        // ending, its memory let go.
        let Ok(maps) = mlv_proc::target::read_maps_text(self.pid) else { return };
        if maps.trim().is_empty() || maps.contains("memlive-agent-rings") {
            return;
        }
        let program = mlv_proc::target::read_exe(self.pid)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "another program".into());
        if ended(&*self) {
            return;
        }
        self.warned_exec = true;
        if let Some(p) = self.procs.get(&self.pid) {
            let text = format!(
                "the program executed {program}, which did not load the agent, so its allocations are no longer traced"
            );
            let warning = Message::warning((self.clock)(), Collector::Agent, text);
            send_waiting(&p.tx, warning, &self.shared, self.clock, &self.stop);
        }
    }

    /// The counters of process `pid`: of its rings, those given back, and
    /// for the target, the fallback ring's.
    fn totals(&self, pid: u32) -> Totals {
        let mut t = self.procs.get(&pid).map(|p| p.retired).unwrap_or_default();
        // No ring past the highest ever claimed has counted anything, nor been
        // touched: read, each would make a page of the memory file.
        for i in 0..self.used() {
            let r = self.shared.ring(i);
            if r.pid.load(Ordering::Relaxed) == pid && r.state.load(Ordering::Acquire) != RING_FREE {
                t.add_ring(r);
            }
        }
        if pid == self.pid {
            t.add_ring(self.shared.ring(self.shared.slots()));
        }
        t
    }

    /// Reports what the agent cost process `pid` so far, and its losses,
    /// in its stream.
    fn report_costs(&mut self, pid: u32) {
        let now = (self.clock)();
        let t = self.totals(pid);
        let Some(p) = self.procs.get_mut(&pid) else { return };
        p.held.push(Event::new(
            now,
            Source::Agent,
            Body::TracerCost { calls: t.calls, sampled: t.sampled, sampled_ns: t.sampled_ns, blocked_ns: t.blocked_ns },
        ));
        if t.lost > p.reported_lost {
            let count = t.lost - p.reported_lost;
            p.reported_lost = t.lost;
            p.held.push(Event::new(now, Source::Agent, Body::Lost { loss: Loss::AgentRing, count }));
        }
        // Each kind is a message of the ledger at its first loss, which
        // says what happened.
        for (loss, count) in
            [(Loss::AgentDamaged, std::mem::take(&mut p.damaged)), (Loss::AgentBroken, std::mem::take(&mut p.broken))]
        {
            if count > 0 {
                p.held.push(Event::new(now, Source::Agent, Body::Lost { loss, count }));
            }
        }
    }

    /// Reports what the agent costs each process, and its losses.
    fn report(&mut self) {
        let pids: Vec<u32> = self.procs.keys().copied().collect();
        for pid in pids {
            self.report_costs(pid);
        }
        self.warn_absent();
        self.warn_stored();
        self.report_losses();
    }

    /// Says how many pointers to malloc and the like the program had stored
    /// itself, once they are counted.
    fn warn_stored(&mut self) {
        let Some(count) = self.stored.take_if(|count| count.is_finished()) else { return };
        let Stored { pointers, all } = count.join().unwrap_or_default();
        // What was read by the pid is the program's only if that still runs.
        if pointers == 0 || !self.alive(self.pid) {
            return;
        }
        let text = format!(
            "the program had stored {}{} to malloc, free or the like before memlive attached. {STORED_POINTERS}, so \
             blocks can be missing, or be listed although they were freed. To trace those calls as well, attach as \
             root with --alloc-via uprobes",
            if all { "" } else { "at least " },
            counted(pointers, "pointer")
        );
        let warning = Event::warning((self.clock)(), Collector::Agent, text);
        self.procs.get_mut(&self.pid).expect("the target is always followed").held.push(warning);
    }

    /// Says that the agent has not started in the program: once that has run for
    /// 3 s, and once it has ended, as a program does whose libraries are not
    /// found.
    fn warn_absent(&mut self) {
        if self.told_absent || self.shared.header().images.load(Ordering::Acquire) > 0 {
            return;
        }
        let now = (self.clock)();
        let warning = |text: &str| Event::warning(now, Collector::Agent, text);
        let said = if !self.alive(self.pid) {
            self.told_absent = true;
            let text = "the agent did not start in the program, so memlive does not know its allocations. Maybe the \
                        program ended while its libraries were being loaded, or it ignores LD_PRELOAD (as setuid \
                        programs do)";
            vec![warning(text), no_scan(now, "the agent did not start in the program")]
        } else if !self.warned_absent && self.started.elapsed() >= Duration::from_secs(3) {
            self.warned_absent = true;
            let text = "the agent has not started in the program yet. Maybe the program is still loading its \
                        libraries, or it ignores LD_PRELOAD (as setuid programs do)";
            vec![warning(text)]
        } else {
            return;
        };
        self.procs.get_mut(&self.pid).expect("the target is always followed").held.extend(said);
    }

    /// Reports what the agent's header and the reader keep, rather than the
    /// rings: records of processes the reader did not know, slots sealed (a
    /// loss) or bound to another definition (a warning), and processes
    /// refused. Each second, and when the agent stopped by itself, its rings
    /// gone.
    fn report_losses(&mut self) {
        if self.unknown > 0 {
            let count = std::mem::take(&mut self.unknown);
            let now = (self.clock)();
            if let Some(p) = self.procs.get_mut(&self.pid) {
                p.held.push(Event::new(now, Source::Agent, Body::Lost { loss: Loss::AgentUnknown, count }));
            }
        }
        // Slots the agent could not point at itself, read-only: calls
        // through them are not traced. The rise since last time is reported as
        // a loss, in time order with the target's events; the count falls when
        // the program closes a library that held some.
        let skipped = self.shared.header().skipped_slots.load(Ordering::Relaxed);
        if skipped < self.skipped_seen {
            self.skipped_seen = skipped;
        }
        if skipped > self.skipped_seen {
            let count = (skipped - self.skipped_seen) as u64;
            self.skipped_seen = skipped;
            let now = (self.clock)();
            if let Some(p) = self.procs.get_mut(&self.pid) {
                p.held.push(Event::new(now, Source::Agent, Body::Lost { loss: Loss::AgentSealed, count }));
                let warning = format!(
                    "{skipped} of the program's pointers to malloc, free and the like lie in memory that cannot be \
                     changed, so memlive does not trace the calls through them"
                );
                send_waiting(
                    &p.tx,
                    Message::warning(now, Collector::Agent, warning),
                    &self.shared,
                    self.clock,
                    &self.stop,
                );
            }
        }
        // Slots bound to another definition than the program's, which
        // keep it: an allocator of a library's own, say. Their calls are not
        // the program's allocator's; a rise is warned of, since they are not
        // traced.
        let foreign = self.shared.header().foreign_slots.load(Ordering::Relaxed);
        if foreign < self.foreign_seen {
            self.foreign_seen = foreign;
        }
        if foreign > self.foreign_seen {
            self.foreign_seen = foreign;
            let now = (self.clock)();
            if let Some(p) = self.procs.get(&self.pid) {
                let warning = format!(
                    "{foreign} places in the program's files call another allocator (one that a library has itself, \
                     or a C library in another namespace), so memlive does not trace these calls"
                );
                send_waiting(
                    &p.tx,
                    Message::warning(now, Collector::Agent, warning),
                    &self.shared,
                    self.clock,
                    &self.stop,
                );
            }
        }
        self.report_refused();
    }

    /// Reports the processes refused since the last report (see
    /// [`Reader::unconfirmed`]), and the records dropped with them, as
    /// losses of the target.
    fn report_refused(&mut self) {
        if self.refused_records == 0 && self.refusals.is_empty() {
            return;
        }
        let count = std::mem::take(&mut self.refused_records);
        let refusals = std::mem::take(&mut self.refusals);
        let more = std::mem::take(&mut self.more_refusals);
        let now = (self.clock)();
        let Some(target) = self.procs.get_mut(&self.pid) else { return };
        if count > 0 {
            target.held.push(Event::new(now, Source::Agent, Body::Lost { loss: Loss::AgentRefused, count }));
        }
        // Each by its pid and why, up to a few.
        let mut named: Vec<String> = refusals.iter().map(|(pid, why)| format!("{pid} ({why})")).collect();
        if more > 0 {
            named.push(format!("{more} more"));
        }
        let warning = if refusals.is_empty() {
            format!("memlive dropped {count} more records of processes that it does not follow")
        } else {
            format!(
                "memlive does not follow these processes, which the agent reported as children of the program: {}. \
                 It dropped their {count} records. memlive only follows a process if the kernel confirms that it is \
                 a child, because the program can write anything into the agent's memory",
                named.join(", ")
            )
        };
        send_waiting(
            &target.tx,
            Message::warning(now, Collector::Agent, warning),
            &self.shared,
            self.clock,
            &self.stop,
        );
    }
}

/// Starts `true` with the agent and reports whether the agent started in
/// it, for `memlive doctor`.
pub fn self_test() -> Result<String> {
    let agent =
        Agent::create(&AgentConfig { slots: 2, ring_bytes: 1 << 16, fallback_bytes: 1 << 16, ..Default::default() })?;
    let program = ["/usr/bin/true", "/bin/true"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .context("there is no `true` program to test the agent with")?;
    let mut cmd = std::process::Command::new(program);
    cmd.envs(agent.env());
    let fds = agent.fds();
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(move || {
            for &(fd, number) in &fds {
                mlv_proc::launch::pass_on(fd, number)?;
            }
            // The agent only records in the process it was prepared for.
            let pid = libc::getpid() as u32;
            let header = libc::mmap(
                std::ptr::null_mut(),
                HEADER_BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fds[0].0,
                0,
            );
            if header != libc::MAP_FAILED {
                (*(header as *mut Header)).target_pid = pid;
                libc::munmap(header, HEADER_BYTES);
            }
            Ok(())
        });
    }
    let status = cmd.status().context("cannot run the test program")?;
    let images = agent.shared.header().images.load(Ordering::Relaxed);
    match (status.success(), images) {
        (true, 1) => Ok(format!("tested with {program}")),
        (false, _) => bail!("{program} failed with the agent in it ({status})"),
        (true, _) => bail!("{program} ran, but the agent did not start in it"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The agent's library needs the glibc of the machine where it was built, or an
    /// older one, as every library does. Built on a new system, it still fits into the
    /// programs of all systems that memlive itself starts on: those with glibc 2.34 or
    /// later.
    #[test]
    fn the_glibc_that_the_library_needs() {
        if built_in() {
            // SAFETY: a string that is there for ever.
            let here = unsafe { CStr::from_ptr(libc::gnu_get_libc_version()) }.to_str().unwrap();
            let here: u32 = here.strip_prefix("2.").and_then(|v| v.split(['.', '-']).next()?.parse().ok()).unwrap();
            let needed = glibc_needed(LIBRARY).unwrap();
            assert!((17..=here.min(34)).contains(&needed), "it needs 2.{needed}, and 2.{here} is here");
        }
    }

    /// A program in a container of 256 MiB, or one that can have no more
    /// addresses than that, keeps most of them.
    #[test]
    fn rings_leave_a_program_its_memory() {
        let most = AgentConfig::default();
        let sizes = |room: u64| {
            let c = most.within(room);
            [c.ring_bytes, c.small_ring_bytes, c.fallback_bytes]
        };
        assert_eq!(sizes(u64::MAX), [most.ring_bytes, most.small_ring_bytes, most.fallback_bytes]);
        assert_eq!(sizes(256 << 20), [256 << 10, 16 << 10, 1 << 20]);
        assert_eq!(sizes(0), [16 << 10, 4 << 10, 16 << 10]);
        for room in [64 << 20, 100 << 20, 700 << 20, 1 << 30] {
            let [large, small, fallback] = sizes(room).map(u64::from);
            let (large_rings, slots) = (u64::from(most.large_rings), u64::from(most.slots));
            let all = large * large_rings + small * (slots - large_rings) + fallback;
            assert!(all < room * 2 / 5, "{all} of {room}");
        }
        let least = AgentConfig { ring_bytes: 4096, small_ring_bytes: 1024, ..most.clone() }.within(0);
        assert_eq!((least.ring_bytes, least.small_ring_bytes), (4096, 1024), "never larger than asked for");
    }

    /// Readings of mappings at programs' starts take a tenth of the reader's
    /// time at most: a tenth of a second at once, then as much as a tenth of
    /// the time since. A reading that took more than was left is paid for
    /// by the time after it.
    #[test]
    fn readings_at_programs_starts_take_a_tenth_of_the_time() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut r = Share::new(t);
        assert!(r.allows(t));
        r.spend(ms(250));
        // 150 ms in debt: paid off by 1.5 s, not before.
        assert!(!r.allows(t + ms(1400)));
        assert!(r.allows(t + ms(1510)));
        r.spend(ms(11));
        // The credit holds a tenth of a second however long the reader waits.
        assert!(r.allows(t + ms(100_000)));
        r.spend(ms(100));
        assert!(!r.allows(t + ms(100_000)));
    }

    /// The program can name a new process in every record of the agent's
    /// memory: the processes set apart that are gone are forgotten past the
    /// limit, one that still runs as it did is kept, and a process that has the
    /// pid of one set apart, which had none or started at another time, is not
    /// taken for it.
    #[test]
    fn processes_set_apart_are_forgotten_once_gone() {
        let me = std::process::id();
        let started = process_state(me).map(|(t, _)| t);
        assert!(started.is_some(), "this process's start");
        let mut set = SetApart::default();
        set.insert(me, started);
        // Above any pid_max: no process has these.
        for pid in 5_000_000..5_100_000 {
            set.insert(pid, None);
            assert!(set.pids.len() <= SetApart::LIMIT + 1, "{} kept", set.pids.len());
        }
        assert!(set.contains(me) && set.holds(me), "this process, running as it did");
        assert!(set.holds(5_099_999), "a pid no process has");
        let mut later = SetApart::default();
        later.insert(me, None);
        assert!(!later.holds(me), "a process with a pid that had none");
        later.insert(me, started.map(|t| t + 1));
        assert!(!later.holds(me), "a process that started at another time");
    }
}
