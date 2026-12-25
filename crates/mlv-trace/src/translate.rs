//! Turning the kernel side's raw records into model events.
//!
//! This is where the effect-timestamp rule is applied: a record carries both
//! the entry and the exit time of its system call, and a removal is stamped
//! with the entry time, a creation with the exit time.

use std::sync::Arc;

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasherDefault, Hasher};

use mlv_core::heap::{CHUNK_SPARE, StackId};
use mlv_core::vma::classify;
use mlv_core::{Body, Event, Loss, PendingChange, Perms, Source, Vma, VmaKind};
use mlv_ebpf_common::agent::MOST_FRAMES;
use mlv_ebpf_common::arch::native;
use mlv_ebpf_common::{AllocRecord, FLAG_IN_ALLOCATOR, NoteRecord, Record, func, kind, python};

use crate::cfi::Walked;
use crate::symbols::{Ask, Asker, Identity, Reading};

/// How many numbers a forked child leaves free for stacks of its parent (see
/// [`Translator::fork`]).
const LEFT_TO_THE_PARENT: StackId = 1024;

const PAGE: u64 = 4096;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const MAP_SHARED: u64 = 0x01;
const MAP_TYPE: u64 = 0x0f;
const MAP_SHARED_VALIDATE: u64 = 0x03;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;
const SHM_RDONLY: u64 = 0o10000;
const SHM_EXEC: u64 = 0o100000;
const CLONE_VM: u64 = 0x100;
const CLONE_THREAD: u64 = 0x10000;

/// The name of a System V segment whose mapping memlive did not see. The
/// kernel names it `/SYSV` and the segment's key in eight hex digits, which
/// only the mapping tells.
const UNSEEN_SEGMENT: &str = "/SYSV???????? (deleted)";

fn page_up(n: u64) -> u64 {
    n.saturating_add(PAGE - 1) & !(PAGE - 1)
}

/// What a call of `kind` in progress changes, as far as the arguments it was
/// entered with tell (see `mlv_core::PendingCall`).
pub(crate) fn pending_changes(kind: u32, a: &[u64; 5]) -> Vec<PendingChange> {
    let range = |start: u64, len: u64| PendingChange::Within(start, start.saturating_add(page_up(len)));
    match kind {
        kind::MMAP if a[3] & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0 => vec![range(a[0], a[1])],
        // Without those, an address is a hint, which the kernel may not
        // follow.
        kind::MMAP => vec![PendingChange::Somewhere(page_up(a[1]))],
        kind::MUNMAP | kind::MPROTECT => vec![range(a[0], a[1])],
        kind::MREMAP => {
            let (old_len, new_len, flags) = (a[1], a[2], a[3]);
            let old = range(a[0], old_len);
            if flags & MREMAP_FIXED != 0 {
                vec![old, range(a[4], new_len)]
            } else if new_len > old_len || flags & MREMAP_DONTUNMAP != 0 {
                // Grown where it is, or moved.
                vec![old, PendingChange::Somewhere(page_up(new_len))]
            } else {
                vec![old]
            }
        }
        kind::BRK => vec![PendingChange::Break(page_up(a[0]))],
        kind::SHMAT => vec![PendingChange::Attach(a[0])],
        kind::SHMDT => vec![PendingChange::Detach(a[0])],
        _ => Vec::new(),
    }
}

/// The ranges whose mappings a call of `kind` that returned `ret` took
/// away or mapped over, as far as its arguments tell. An attach's range is
/// known only once its size is (see [`Translator::translate_with_stack`]).
fn taken_away(kind: u32, a: &[u64; 6], ret: u64) -> Vec<(u64, u64)> {
    let range = |start: u64, len: u64| (start, start.saturating_add(page_up(len)));
    match kind {
        kind::MUNMAP => vec![range(a[0], a[1])],
        kind::MMAP if a[3] & MAP_FIXED != 0 => vec![range(ret, a[1])],
        // Moved: from all of the old range, to the new.
        kind::MREMAP if ret != a[0] => vec![range(a[0], a[1]), range(ret, a[2])],
        // Made smaller where it is: its end.
        kind::MREMAP => vec![(range(a[0], a[2]).1, range(a[0], a[1]).1)],
        _ => Vec::new(),
    }
}

/// The call stack of a call, innermost first; empty if it is not known.
#[derive(Clone, Copy, Debug, Default)]
pub struct Callers<'a> {
    pub frames: &'a [u64],
    /// Nothing tells who called the last function.
    pub cut: bool,
}

impl<'a> From<&'a [u64]> for Callers<'a> {
    fn from(frames: &'a [u64]) -> Self {
        Callers { frames, cut: false }
    }
}

impl<'a> From<&'a Walked> for Callers<'a> {
    fn from(walked: &'a Walked) -> Self {
        Callers { frames: &walked.frames, cut: walked.cut }
    }
}

/// What the loader can find out about a mapped file while the descriptor
/// is still open: path, device and inode.
#[derive(Clone, Debug, Default)]
pub struct FileInfo {
    pub path: Arc<str>,
    pub dev: (u32, u32),
    pub inode: u64,
}

/// A fast hash for return addresses (the multiplicative hash of rustc's
/// FxHasher). Stacks are looked up once per allocation, millions of times a
/// second, and come from the traced program, not from an attacker who could
/// choose colliding keys, so the default SipHash's protection is not needed.
#[derive(Default)]
pub struct FrameHasher(u64);

impl Hasher for FrameHasher {
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.write_u64(u64::from_le_bytes(word));
        }
    }

    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }

    fn write_usize(&mut self, v: usize) {
        self.write_u64(v as u64);
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

/// How long before a fork the names of a stack must have been sent for the parent's model
/// to have them at the fork (see [`Translator::fork`]). Events wait a while until they are
/// put in order, and a child's first record can come some time after its fork.
const NAMES_LATE_NS: u64 = 2_000_000_000;

/// Which of the blocks traced have glibc's chunk header before them. Other
/// allocators keep none: the word there is whatever lies before the block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Headers {
    /// Every one: malloc is glibc's, and no other allocator is probed.
    All,
    /// Those of malloc, which is glibc's. An allocator linked into the program
    /// is probed too, and may have made the block.
    Some,
    /// None that is known: another malloc is in use.
    None,
}

pub struct Translator {
    /// The current program break (end of the brk heap), once known.
    brk: Option<u64>,
    /// Looks up an open file descriptor of the target: `(tgid, fd)`.
    resolve_fd: fn(u32, i32) -> Option<FileInfo>,
    /// Looks up the System V segment that a process attached: `(tgid,
    /// address, id)`, as `mlv_proc::segments::attached_segment` does.
    resolve_segment: fn(u32, u64, u64) -> Option<Vma>,
    /// The System V shared memory segments attached, by the address each
    /// was attached at: the ranges of it still mapped there. `shmdt` takes
    /// out what is left of the segment attached at its address, and nothing
    /// else. The kernel finds the pieces by their offset from that address,
    /// so what the program unmapped of it, mapped over or moved is no longer
    /// the segment's there. Pieces that `mprotect` split off stay.
    attached: BTreeMap<u64, Vec<(u64, u64)>>,
    /// Interned stacks, with when each was announced. Ids are odd for eBPF
    /// and even for the preload agent (0 is "no stack"): when both trace
    /// one program (launched as root, eBPF sees the system calls and the
    /// agent the allocations), their stacks go to one model and must not
    /// share an id. The step of two costs a bit per id in a recording.
    stacks: HashMap<Vec<u64>, (StackId, u64), BuildHasherDefault<FrameHasher>>,
    /// Stacks cut at the frames kept, interned apart: a stack that ended
    /// after those same frames is another stack.
    cut_stacks: HashMap<Vec<u64>, (StackId, u64), BuildHasherDefault<FrameHasher>>,
    /// The most frames of a stack kept. Whoever walks a stack walks one
    /// frame more than this (the kernel side, the preload agent), so that a
    /// stack that goes deeper comes longer, and is cut here and marked so.
    cap: usize,
    next_stack: StackId,
    /// Where new stacks go to be named.
    symbolize: Option<Asker>,
    /// What waits to go to the symbolizer, with when the process did it:
    /// new stacks, at their first use, and the programs it started. It goes
    /// in that order (see [`Translator::send_names`]).
    to_name: Vec<(u64, Ask)>,
    /// Who the events come from.
    source: Source,
    /// Per thread, the address it freed last, the size the call gave (0 if
    /// none) and whether it was the thread's first free of a small block (see
    /// `freeing`), while nothing else of that thread came after it: a repeat is
    /// the same free reported twice (see `translate_with_stack`), and is
    /// dropped. Looked up for every allocation and free: a fast hash of the
    /// thread.
    last_free: mlv_core::heap::FastMap<u32, (u64, u64, bool)>,
    /// For each address in `last_free`, the thread whose last free it is.
    /// Once any thread is given the block again (an allocation returns its
    /// address), that thread's next free of it is no repeat: glibc hands a
    /// block one thread freed to the next thread that asks, often at once.
    freed_by: mlv_core::heap::FastMap<u64, u32>,
    /// Under eBPF, the threads that freed a block small enough for the cache
    /// glibc keeps for each thread ([`CACHED_MOST`]), until they end. The first
    /// such free of a thread comes twice: glibc (2.42 and later) sets the cache
    /// up in it, and then jumps to the start of `free`, where the probe is.
    freeing: mlv_core::heap::FastMap<u32, ()>,
    /// Frees reported twice, whose repeat was dropped.
    pub repeated_frees: u64,
    /// Which blocks freed have glibc's chunk header before them, which gives
    /// the size of one that was allocated before tracing.
    pub headers: Headers,
    /// The smallest block reported, by the size asked for (0: every block).
    /// The kernel side leaves out the calls it knows to be about smaller
    /// ones, and this leaves out the rest (see [`Translator::reported`]).
    min_alloc: u64,
    /// With a minimum, the live blocks reported: whatever happens to them is
    /// reported too.
    kept: mlv_core::heap::FastMap<u64, ()>,
    /// Tracing started with the program, so that every block it has was
    /// seen allocated: one that is not in `kept` was too small.
    from_start: bool,
}

/// The usable size of a glibc chunk from its header: the chunk size is in
/// the upper bits, flags in the lowest three (bit 1: mapped by mmap, which
/// has a 16-byte overhead instead of 8). Implausible values give `None`.
pub fn glibc_usable_size(header: u64) -> Option<u64> {
    let chunk = header & !7;
    let overhead = if header & 2 != 0 { 16 } else { 8 };
    (32..1 << 40).contains(&chunk).then(|| chunk - overhead)
}

/// The most bytes that a block in the cache of a thread holds (glibc's tcache),
/// unless the program raises that with the tunable `glibc.malloc.tcache_max`.
const CACHED_MOST: u64 = 1032;

/// Return addresses as the kernel's walk of a program's stack gave them,
/// without signatures: on aarch64 those it read from frame records may
/// carry one, as may the link register. Borrowed as they are where none does.
pub fn unsigned(frames: &[u64]) -> std::borrow::Cow<'_, [u64]> {
    if frames.iter().all(|&f| native::strip_signature(f) == f) {
        return std::borrow::Cow::Borrowed(frames);
    }
    std::borrow::Cow::Owned(frames.iter().map(|&f| native::strip_signature(f)).collect())
}

/// `frames` with `caller` put after the first frame: the kernel side read
/// it because the first frame is in an allocator function that keeps no
/// frame pointer (see `frameless`), which the walk skipped. None when there
/// is nothing to add: no caller, or the walk has it already.
pub fn with_caller(frames: &[u64], caller: u64) -> Option<Vec<u64>> {
    // Read from the program's stack: on aarch64 it may carry a signature.
    let caller = native::strip_signature(caller);
    if caller == 0 || frames.is_empty() || frames.get(1) == Some(&caller) {
        return None;
    }
    let mut fixed = Vec::with_capacity(frames.len() + 1);
    fixed.push(frames[0]);
    fixed.push(caller);
    fixed.extend_from_slice(&frames[1..]);
    Some(fixed)
}

fn perms(prot: u64, shared: bool) -> Perms {
    Perms { read: prot & PROT_READ != 0, write: prot & PROT_WRITE != 0, exec: prot & PROT_EXEC != 0, shared }
}

/// The name of a task, from the 16 bytes of `comm` a record carries.
pub(crate) fn comm_name(words: [u64; 2]) -> Arc<str> {
    name(words)
}

/// Whether an mmap (`kind::MMAP`) mapped code from a file.
pub(crate) fn maps_code(r: &Record) -> bool {
    r.args[2] & PROT_EXEC != 0 && r.args[3] & MAP_ANONYMOUS == 0
}

/// Who the program an exec record (`kind::EXEC`) started is, as its args 4
/// and 5 say; None when the kernel side knew neither part.
pub(crate) fn exec_identity(args: &[u64; 6]) -> Option<Identity> {
    let id = Identity { vdso: args[4], exe_inode: args[5] };
    (id != Identity::default()).then_some(id)
}

fn name(words: [u64; 2]) -> Arc<str> {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&words[0].to_le_bytes());
    bytes[8..].copy_from_slice(&words[1].to_le_bytes());
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(16);
    String::from_utf8_lossy(&bytes[..len]).into()
}

impl Translator {
    /// `brk` is the program break when tracing starts (the end of `[heap]`
    /// in the maps, or the start of the heap area if it is still empty).
    pub fn new(brk: Option<u64>, resolve_fd: fn(u32, i32) -> Option<FileInfo>) -> Translator {
        Translator {
            brk,
            resolve_fd,
            resolve_segment: |_, _, _| None,
            attached: BTreeMap::new(),
            stacks: HashMap::default(),
            cut_stacks: HashMap::default(),
            cap: mlv_ebpf_common::ALLOC_FRAMES,
            next_stack: 1,
            symbolize: None,
            to_name: Vec::new(),
            source: Source::Ebpf,
            last_free: Default::default(),
            freed_by: Default::default(),
            freeing: Default::default(),
            repeated_frees: 0,
            headers: Headers::All,
            min_alloc: 0,
            kept: Default::default(),
            from_start: false,
        }
    }

    /// Reports only what happens to blocks of at least `bytes`, by the size
    /// asked for (0: to every block). `from_start` says that tracing starts
    /// with the program, which has no blocks from before then.
    pub fn with_min_alloc(mut self, bytes: u64, from_start: bool) -> Translator {
        (self.min_alloc, self.from_start) = (bytes, from_start);
        self
    }

    /// Marks the events as coming from `source` (the preload agent uses
    /// the same records), and numbers its stacks accordingly.
    pub fn with_source(mut self, source: Source) -> Translator {
        self.source = source;
        self.next_stack = if source == Source::Agent { 2 } else { 1 };
        self
    }

    /// Keeps at most `cap` frames of each stack (the kernel side's
    /// [`mlv_ebpf_common::ALLOC_FRAMES`] otherwise).
    pub fn with_cap(mut self, cap: usize) -> Translator {
        self.cap = cap;
        self
    }

    /// The process started a program at `exec_ns`, of identity `id` when
    /// its start record said it (the preload agent's, or the eBPF
    /// programs' record of an exec): its first, or one it executed, whose
    /// addresses hold other code. The stacks first seen before it must not
    /// be reused. Their ids are not reused either, since the model still
    /// knows them. The symbolizer is told, in order with the stacks, with
    /// the program's mappings when they were read as its start was taken
    /// (`reading`).
    ///
    /// Stacks first seen at `exec_ns` or later are the new program's, and
    /// are kept. The agent's reader reads one ring at a time, so the new
    /// program's first records in other rings can be read before the
    /// exec's own record. Forgotten, their stacks would be announced again
    /// under new ids, and named twice.
    pub fn program_started(&mut self, exec_ns: u64, id: Option<Identity>, reading: Option<Reading>) {
        self.stacks.retain(|_, &mut (_, first)| first >= exec_ns);
        self.cut_stacks.retain(|_, &mut (_, first)| first >= exec_ns);
        self.kept.clear();
        self.from_start = true;
        if let Some(asker) = &self.symbolize {
            self.to_name.push((exec_ns, asker.program(id, reading)));
        }
    }

    /// Sends the symbolizer what the process did before `until`, everything
    /// when None, in the order it did it: each program's start after the
    /// stacks of the program it replaced and before its own, which are named
    /// from its mappings. The agent's reader reads one ring at a time, so a
    /// new program's first stacks can be read before its start: what is not
    /// before `until`, the oldest record still unread, waits.
    pub fn send_names(&mut self, until: Option<u64>) {
        let Some(asker) = &self.symbolize else { return };
        if self.to_name.is_empty() {
            return;
        }
        // A start before stacks of its time: the agent stamps the program's
        // calls only after its start.
        self.to_name.sort_by_key(|(ts, ask)| (*ts, matches!(ask, Ask::Stack(..))));
        let ready = until.map_or(self.to_name.len(), |h| self.to_name.partition_point(|&(ts, _)| ts < h));
        for (_, ask) in self.to_name.drain(..ready) {
            asker.ask(ask);
        }
    }

    /// The process has ended, and its pid may name another process by now: no
    /// descriptor or segment is looked up by its pid any more. A file it
    /// mapped is named by its descriptor's number only, and a segment it
    /// attached without its key.
    pub fn forget_descriptors(&mut self) {
        self.resolve_fd = |_, _| None;
        self.resolve_segment = |_, _, _| None;
    }

    /// Finds each System V segment the process attaches through `resolve`:
    /// `(tgid, address, id)` gives the segment of that id attached there, as
    /// one mapping. Without it, only the size the kernel side gives tells an
    /// attach.
    pub fn with_segments(mut self, resolve: fn(u32, u64, u64) -> Option<Vma>) -> Translator {
        self.resolve_segment = resolve;
        self
    }

    /// The segments attached when tracing started, from the process's
    /// mappings then (sorted by address), so that detaching them is told too.
    pub fn with_attached(mut self, vmas: &[Vma]) -> Translator {
        for v in vmas {
            if let Some(at) = v.attached_at() {
                let pieces = self.attached.entry(at).or_default();
                match pieces.last_mut() {
                    Some(last) if last.1 == v.start => last.1 = v.end,
                    _ => pieces.push((v.start, v.end)),
                }
            }
        }
        self
    }

    /// What is mapped from `start` to `end` is no segment's any more.
    fn cut_attached(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.attached.retain(|_, pieces| {
            let left = |&(s, e): &(u64, u64)| [(s, e.min(start)), (s.max(end), e)];
            *pieces = pieces.iter().flat_map(left).filter(|(s, e)| s < e).collect();
            !pieces.is_empty()
        });
    }

    /// Sends each new stack to the symbolizer (see [`Translator::send_names`]).
    pub fn with_symbolizer(mut self, asker: impl Into<Asker>) -> Translator {
        self.symbolize = Some(asker.into());
        self
    }

    /// The mappings last read of this one's process, if any were (see
    /// [`Asker::last_read`]).
    pub(crate) fn last_read(&self) -> Option<Reading> {
        self.symbolize.as_ref()?.last_read()
    }

    /// The translator of a child process this one's process forked at
    /// `fork_ns`, whose stacks go to `symbolize`. The child's memory is a copy
    /// of its parent's, so the program break and the stacks seen so far mean
    /// the same in it, with the same ids: the child's model starts as a copy of
    /// the parent's, which knows them (`Model::inherit`). It knows only those
    /// announced before the fork, though, so only those are kept; and the names
    /// of some of these reach the parent's model only after the fork, so the
    /// child's symbolizer is asked for them again. Naming can take long, however early
    /// a stack was announced: the debug information of a large program is read first.
    ///
    /// New stacks take new ids in each process, which never meet in one model. A
    /// record of another thread of the parent, made just before the fork, can be read
    /// after this. Its stack is in the child's model too, so the child's own ids begin
    /// some way past the parent's. If they met, blocks from before the fork would show
    /// the functions of the child's stack.
    ///
    /// The child runs its parent's program, of identity `id` when known,
    /// until it executes another; `reading` holds the child's mappings when
    /// they were read as its fork was taken. Otherwise it can have ended already:
    /// it had the mappings last read of its parent.
    pub fn fork(
        &self,
        fork_ns: u64,
        symbolize: Option<Asker>,
        id: Option<Identity>,
        reading: Option<Reading>,
    ) -> Translator {
        type Stacks = HashMap<Vec<u64>, (StackId, u64), BuildHasherDefault<FrameHasher>>;
        let before = |stacks: &Stacks| -> Stacks {
            stacks.iter().filter(|(_, (_, ts))| *ts < fork_ns).map(|(f, v)| (f.clone(), *v)).collect()
        };
        let (stacks, cut_stacks) = (before(&self.stacks), before(&self.cut_stacks));
        let mut to_name = Vec::new();
        if let Some(asker) = &symbolize {
            let parent = self.symbolize.as_ref();
            let reading = reading.or_else(|| self.last_read());
            // The program first: the stacks asked for again are its.
            to_name.push((0, asker.program(id, reading)));
            let named = asker.named_before(parent, fork_ns.saturating_sub(NAMES_LATE_NS));
            for (frames, &(stack, ts)) in stacks.iter().chain(&cut_stacks) {
                if !named.contains_key(&stack) {
                    to_name.push((ts, Ask::Stack(stack, frames.clone())));
                }
            }
        }
        Translator {
            brk: self.brk,
            resolve_fd: self.resolve_fd,
            resolve_segment: self.resolve_segment,
            attached: self.attached.clone(),
            stacks,
            cut_stacks,
            cap: self.cap,
            next_stack: self.next_stack + 2 * LEFT_TO_THE_PARENT,
            symbolize,
            to_name,
            source: self.source,
            last_free: Default::default(),
            freed_by: Default::default(),
            freeing: Default::default(),
            repeated_frees: 0,
            headers: self.headers,
            min_alloc: self.min_alloc,
            kept: self.kept.clone(),
            from_start: self.from_start,
        }
    }

    /// The id of `frames`, announcing a new stack with a `Stack` event. A
    /// stack longer than the frames kept (see [`Translator::with_cap`]) is
    /// cut there and marked so. One with functions of Python is kept as far as the agent
    /// can record it.
    pub fn intern(&mut self, frames: &[u64], ts: u64, out: &mut Vec<Event>) -> StackId {
        let cap = match frames {
            // The word for Python itself takes no function's place.
            [python::ITSELF, ..] => self.cap + 1,
            [.., last] if python::is_frame(*last) => MOST_FRAMES,
            _ => self.cap,
        };
        self.intern_capped(frames, cap, ts, out)
    }

    /// As [`Translator::intern`], keeping at most `cap` frames: for the
    /// kernel side's live blocks, which keep fewer.
    pub fn intern_capped(&mut self, frames: &[u64], cap: usize, ts: u64, out: &mut Vec<Event>) -> StackId {
        self.intern_as(&frames[..frames.len().min(cap)], frames.len() > cap, ts, out)
    }

    /// As [`Translator::intern`], of a stack that may be cut already.
    fn intern_callers(&mut self, stack: Callers<'_>, ts: u64, out: &mut Vec<Event>) -> StackId {
        if stack.cut && stack.frames.len() <= self.cap {
            self.intern_as(stack.frames, true, ts, out)
        } else {
            self.intern(stack.frames, ts, out)
        }
    }

    /// As [`Translator::intern`], keeping all of `frames`: a stack that is `cut`
    /// there or not.
    fn intern_as(&mut self, frames: &[u64], cut: bool, ts: u64, out: &mut Vec<Event>) -> StackId {
        if frames.is_empty() {
            return mlv_core::heap::NO_STACK;
        }
        let stacks = if cut { &mut self.cut_stacks } else { &mut self.stacks };
        if let Some(&(id, _)) = stacks.get(frames) {
            return id;
        }
        let id = self.next_stack;
        self.next_stack += 2;
        stacks.insert(frames.to_vec(), (id, ts));
        out.push(Event::new(ts, self.source, Body::Stack { id, frames: frames.to_vec(), cut }));
        if self.symbolize.is_some() {
            self.to_name.push((ts, Ask::Stack(id, frames.to_vec())));
        }
        id
    }

    /// Thread `tid` did something else than free: its last free is no
    /// longer one that a repeat could follow.
    fn forget_free(&mut self, tid: u32) {
        if let Some((addr, ..)) = self.last_free.remove(&tid)
            && self.freed_by.get(&addr) == Some(&tid)
        {
            self.freed_by.remove(&addr);
        }
    }

    /// An allocation of any thread returned the block at `addr`: the
    /// thread that freed it last may be given it and free it again, which
    /// is then no repeat.
    fn given(&mut self, addr: u64) {
        if addr != 0
            && let Some(tid) = self.freed_by.remove(&addr)
            && self.last_free.get(&tid).is_some_and(|&(last, ..)| last == addr)
        {
            self.last_free.remove(&tid);
        }
    }

    /// Which blocks of an allocation call are reported: the one that a
    /// realloc gave up, `old` (0: none), or 0 if it is not, and whether the
    /// block of `size` bytes that the call returned at `new` is.
    ///
    /// With a minimum size, a block is reported if at least that much was
    /// asked for, and then whatever happens to it, so that a block reported
    /// always leaves the heap again, and one that is not never seems to be
    /// freed.
    fn reported(&mut self, old: u64, new: u64, size: u64) -> (u64, bool) {
        if self.min_alloc == 0 {
            return (old, true);
        }
        let known = old != 0 && self.kept.remove(&old).is_some();
        let large = new != 0 && size >= self.min_alloc;
        if large {
            self.kept.insert(new, ());
        }
        // A walk of the heap may have found a block from before tracing
        // started, so its end is passed on. One made small most likely was
        // small before, as most are, and is left out.
        let older = !self.from_start && (large || new == 0);
        (if known || older { old } else { 0 }, large)
    }

    /// Whether the free of the block at `addr` is reported (see
    /// [`Translator::reported`]). `header` is the word before the block, and
    /// `given` the size the call gave (0: none).
    fn free_reported(&mut self, addr: u64, header: u64, given: u64) -> bool {
        if self.min_alloc == 0 || self.kept.remove(&addr).is_some() {
            return true;
        }
        // What the block can hold, where the word before it looks like
        // glibc's header, whose chunk sizes are multiples of 16.
        let usable = glibc_usable_size(header).filter(|_| header & 8 == 0).unwrap_or(0);
        if !self.from_start {
            // It may be a block from before tracing started.
            return if given != 0 { given >= self.min_alloc } else { usable >= self.min_alloc };
        }
        // The block was too small to be reported, or was freed before. The
        // second is a wrong free, and is reported where the block's size
        // rules out the first.
        let known = self.headers == Headers::All && header & 2 == 0;
        let large = known && usable >= self.min_alloc + CHUNK_SPARE;
        large || given >= self.min_alloc
    }

    /// The free that the arguments `a` of its record tell of.
    fn free_of(&self, a: &[u64; 6]) -> Body {
        let size = match a[2] {
            0 if self.headers != Headers::None => glibc_usable_size(a[1]),
            0 => None,
            size => Some(size),
        };
        Body::Free { addr: a[0], size, stack: mlv_core::heap::NO_STACK }
    }

    /// The free of a block that the kernel side has not in its list of the live ones: one
    /// from before tracing started, or one smaller than the minimum, which is left out. No
    /// record tells of the thread's other calls there, so two such frees in a row say nothing.
    pub fn translate_unlisted_free(&mut self, r: &Record, out: &mut Vec<Event>) {
        let [addr, header, given, moved, ..] = r.args;
        // The kernel side tells of a block that a realloc gave up only if it may have been
        // large enough. It cannot see that a program was executed since.
        let reported = match moved {
            0 => self.free_reported(addr, header, given),
            _ => self.min_alloc == 0 || !self.from_start,
        };
        if reported {
            out.push(Event { ts_ns: r.entry_ns, tid: r.tid, src: self.source, body: self.free_of(&r.args) });
        }
    }

    /// An annotation from the program's USDT probes: the same events the
    /// preload agent makes of the same calls.
    pub fn translate_note(&mut self, r: &NoteRecord, out: &mut Vec<Event>) {
        self.forget_free(r.tid);
        let end = r.text.iter().position(|&c| c == 0).unwrap_or(r.text.len());
        let text: Arc<str> = String::from_utf8_lossy(&r.text[..end]).into();
        let body = match r.kind {
            kind::POOL_ALLOC => {
                let stack = self.intern(&[], r.ts_ns, out);
                Body::PoolAlloc { pool: text, addr: r.ptr, size: r.size, stack }
            }
            kind::POOL_FREE => Body::PoolFree { pool: text, addr: r.ptr },
            _ => Body::Mark { label: text },
        };
        out.push(Event { ts_ns: r.ts_ns, tid: r.tid, src: Source::Ebpf, body });
    }

    pub fn translate_alloc(&mut self, r: &AllocRecord, out: &mut Vec<Event>) {
        let frames = unsigned(&r.frames[..(r.nframes as usize).min(r.frames.len())]);
        let fixed = with_caller(&frames, r.caller);
        let frames: &[u64] = fixed.as_deref().unwrap_or(&frames);
        self.translate_alloc_parts(r.func, r.tid, r.entry_ns, r.ts_ns, r.args, r.ret, frames, out);
    }

    /// An allocation call `func(args) = ret` made by thread `tid`, entered
    /// at `entry_ns` and returned at `ts_ns`.
    #[allow(clippy::too_many_arguments, reason = "the fields of one record")]
    pub fn translate_alloc_parts<'a>(
        &mut self,
        func: u32,
        tid: u32,
        entry_ns: u64,
        ts_ns: u64,
        a: [u64; 3],
        ret: u64,
        stack: impl Into<Callers<'a>>,
        out: &mut Vec<Event>,
    ) {
        self.forget_free(tid);
        self.given(ret);
        // A product that does not fit asks for more than there is: the
        // call fails.
        let size = match func {
            func::CALLOC => a[0].saturating_mul(a[1]),
            func::REALLOC => a[1],
            func::REALLOCARRAY => a[1].saturating_mul(a[2]),
            func::ALIGNED_ALLOC | func::MEMALIGN => a[1],
            func::POSIX_MEMALIGN => a[2],
            _ => a[0],
        };
        // Null from realloc means that the block was freed if the size asked
        // for is 0. For any other size the call failed, and the block is as
        // it was.
        let old = match func {
            func::REALLOC | func::REALLOCARRAY if ret != 0 || size == 0 => a[0],
            _ => 0,
        };
        let (old, reported) = self.reported(old, ret, size);
        if old == 0 && !reported {
            return;
        }
        let stack = self.intern_callers(stack.into(), ts_ns, out);
        let (ts_ns, body) = match old {
            0 => (ts_ns, Body::Alloc { addr: ret, size, stack }),
            // Of the block's move into one too small, the end is reported.
            _ if !reported && ret != 0 => (entry_ns, Body::Free { addr: old, size: None, stack }),
            _ => (ts_ns, Body::Realloc { old, new: ret, size, begin_ns: entry_ns, stack }),
        };
        out.push(Event { ts_ns, tid, src: self.source, body });
    }

    pub fn translate(&mut self, r: &Record, out: &mut Vec<Event>) {
        self.translate_with_stack(r, Callers::default(), out);
    }

    /// A record, and for a change of the address space the call stack of
    /// the system call that made it.
    pub fn translate_with_stack<'a>(&mut self, r: &Record, stack: impl Into<Callers<'a>>, out: &mut Vec<Event>) {
        let a = r.args;
        if r.kind == kind::FREE && !self.free_reported(a[0], a[1], a[2]) {
            self.forget_free(r.tid);
            return;
        }
        // A free of the same block by the same thread, with no allocation
        // of that thread between the two, is one call reported twice: glibc's
        // free started over (see `freeing`), or one probed free function called
        // another (mimalloc's sized operator delete calls its free), the first
        // with the size and the second without, so the first is kept. Other
        // records of the thread can come between the two (a scheduler's sample
        // of its stack pointer when it is preempted there); no other thread can
        // be given the block before the inner free has released it. Once any
        // thread is given it (an allocation returns its address, whoever called
        // it), the next free of it is a new call: glibc hands a block one
        // thread freed to the next thread that asks, which may hand it back to
        // be freed by the first again. (Freeing a block twice in a row is a
        // double free, which allocators stop the program for.) An allocation
        // whose state the eBPF programs lost comes between too
        // (`kind::ALLOC_LOST`, with the address it returned); one whose record
        // did not fit in the ring is not seen. A repeat that is not a sized
        // free's inner call is counted, since a double free in a row looks the
        // same: as glibc's own if it repeats the thread's first free of a small
        // block, which is expected, and as a repeated free otherwise. A third
        // report is a repeated free.
        let first = r.kind == kind::FREE
            && self.source == Source::Ebpf
            && glibc_usable_size(a[1]).is_some_and(|usable| usable <= CACHED_MOST)
            && self.freeing.insert(r.tid, ()).is_none();
        if r.kind == kind::FREE {
            match self.last_free.insert(r.tid, (a[0], a[2], first)) {
                Some((addr, given, was_first)) if addr == a[0] => {
                    self.repeated_frees += 1;
                    if given != 0 && a[2] == 0 {
                        // The sized free's inner call. That one may set up the
                        // thread's cache, and then comes once more: glibc's
                        // free_sized calls free.
                        self.last_free.insert(r.tid, (addr, 0, was_first));
                    } else {
                        let loss = if was_first { Loss::FirstFreeTwice } else { Loss::RepeatedFree };
                        let body = Body::Lost { loss, count: 1 };
                        out.push(Event { ts_ns: r.ts_ns, tid: r.tid, src: self.source, body });
                    }
                    return;
                }
                Some((addr, ..)) if self.freed_by.get(&addr) == Some(&r.tid) => {
                    self.freed_by.remove(&addr);
                }
                _ => {}
            }
            self.freed_by.insert(a[0], r.tid);
        }
        let src = self.source;
        let changes_mappings = matches!(
            r.kind,
            kind::MMAP
                | kind::MUNMAP
                | kind::MREMAP
                | kind::MPROTECT
                | kind::BRK
                | kind::MADVISE
                | kind::SHMAT
                | kind::SHMDT
        );
        let stack =
            if changes_mappings { self.intern_callers(stack.into(), r.ts_ns, out) } else { mlv_core::heap::NO_STACK };
        if !self.attached.is_empty() {
            for (s, e) in taken_away(r.kind, &a, r.ret as u64) {
                self.cut_attached(s, e);
            }
        }
        let mut push = |ts: u64, body: Body| out.push(Event { ts_ns: ts, tid: r.tid, src, body });
        match r.kind {
            kind::MMAP => {
                let (start, len, prot, flags, fd) = (r.ret as u64, page_up(a[1]), a[2], a[3], a[4] as i32);
                let shared = matches!(flags & MAP_TYPE, MAP_SHARED | MAP_SHARED_VALIDATE);
                let perms = perms(prot, shared);
                let anonymous = flags & MAP_ANONYMOUS != 0 || fd < 0;
                let mut vma = Vma {
                    start,
                    end: start.saturating_add(len),
                    perms,
                    offset: 0,
                    dev: (0, 0),
                    inode: 0,
                    name: None,
                    kind: classify(perms, 0, None),
                };
                if !anonymous {
                    vma.offset = a[5];
                    match (self.resolve_fd)(r.tgid, fd) {
                        Some(f) => {
                            vma.name = Some(f.path);
                            vma.dev = f.dev;
                            vma.inode = f.inode;
                        }
                        // The descriptor was closed before it could be
                        // looked up (the dynamic loader closes libraries
                        // right after mapping them). The next /proc
                        // snapshot names the file.
                        None => vma.name = Some(format!("[file, fd {fd}]").into()),
                    }
                    vma.kind = classify(perms, vma.inode.max(1), vma.name.as_deref());
                }
                // Made inside malloc: an arena, or a block too large for one.
                if r.flags & FLAG_IN_ALLOCATOR != 0 && anonymous {
                    vma.kind = VmaKind::Malloc;
                }
                push(r.ts_ns, Body::Map { vma: Box::new(vma), stack });
            }
            kind::FREE => push(r.entry_ns, self.free_of(&a)),
            kind::MUNMAP => push(r.entry_ns, Body::Unmap { start: a[0], len: page_up(a[1]), stack }),
            kind::MREMAP => push(
                r.ts_ns,
                Body::Remap {
                    old_start: a[0],
                    old_len: page_up(a[1]),
                    new_start: r.ret as u64,
                    new_len: page_up(a[2]),
                    begin_ns: r.entry_ns,
                    stack,
                },
            ),
            kind::MPROTECT => {
                push(r.ts_ns, Body::Protect { start: a[0], len: page_up(a[1]), perms: perms(a[2], false), stack })
            }
            kind::BRK => {
                let new = r.ret as u64;
                // The kernel side sees every call, so the previous one says
                // where the break was. The preload agent sees only the
                // program's own calls, not the allocator's, and says it
                // itself (in the second argument).
                let previous = self.brk.replace(new);
                if let Some(old) = if a[1] != 0 { Some(a[1]) } else { previous } {
                    let (old_end, new_end) = (page_up(old), page_up(new));
                    if new_end > old_end {
                        let perms = Perms { read: true, write: true, exec: false, shared: false };
                        let name: Arc<str> = "[heap]".into();
                        let kind = classify(perms, 0, Some(&name));
                        let heap = Vma {
                            start: old_end,
                            end: new_end,
                            perms,
                            offset: 0,
                            dev: (0, 0),
                            inode: 0,
                            name: Some(name),
                            kind,
                        };
                        push(r.ts_ns, Body::Map { vma: Box::new(heap), stack });
                    } else if new_end < old_end {
                        push(r.entry_ns, Body::Unmap { start: new_end, len: old_end - new_end, stack });
                    }
                }
            }
            kind::MADVISE => push(r.entry_ns, Body::Discard { start: a[0], len: page_up(a[1]), stack }),
            kind::SHMAT => {
                let (id, flags, at, len) = (a[0], a[2], r.ret as u64, a[3]);
                // The kernel side gives the size the segment was mapped with,
                // 0 if it could not, and the mapping there gives its name and
                // device while the segment is attached. One detached by the
                // time this is read is told without them; if its size is
                // unknown too, it is not shown, and a comparison with /proc
                // finds it gone too.
                let found = (self.resolve_segment)(r.tgid, at, id);
                let end = match (len, &found) {
                    (0, None) => return,
                    (0, Some(v)) => v.end,
                    _ => at.saturating_add(len),
                };
                let (name, dev) = match found {
                    Some(v) => (v.name, v.dev),
                    None => (Some(UNSEEN_SEGMENT.into()), (0, 0)),
                };
                let perms =
                    Perms { read: true, write: flags & SHM_RDONLY == 0, exec: flags & SHM_EXEC != 0, shared: true };
                let kind = classify(perms, id, name.as_deref());
                let vma = Vma { start: at, end, perms, offset: 0, dev, inode: id, name, kind };
                // With SHM_REMAP it took the place of what was mapped there.
                self.cut_attached(vma.start, vma.end);
                self.attached.insert(at, vec![(vma.start, vma.end)]);
                push(r.ts_ns, Body::Map { vma: Box::new(vma), stack });
            }
            kind::SHMDT => {
                for (start, end) in self.attached.remove(&a[0]).unwrap_or_default() {
                    push(r.entry_ns, Body::Unmap { start, len: end - start, stack });
                }
            }
            kind::CLONE3 => {
                let (flags, stack, size, tls) = (a[0], a[1], a[2], a[3]);
                if flags & CLONE_VM != 0 && stack != 0 && size != 0 {
                    let end = stack.saturating_add(size);
                    push(r.ts_ns, Body::ThreadStack { tid: r.ret as u32, start: stack, end, tls });
                }
            }
            kind::CLONE => {
                // clone(flags, newsp, parent_tid, child_tid, tls) on x86-64.
                let (flags, sp, tls) = (a[0], a[1], a[4]);
                if flags & CLONE_VM != 0 && sp != 0 {
                    push(r.ts_ns, Body::ThreadStack { tid: r.ret as u32, start: 0, end: sp, tls });
                }
            }
            kind::TASK_NEW => {
                let (child, flags) = (a[0] as u32, a[1]);
                let mut n = name([a[2], a[3]]);
                if flags & (CLONE_THREAD | CLONE_VM) == 0 {
                    // A forked child process, with an address space of its own.
                    push(r.ts_ns, Body::Fork { child, name: n });
                    return;
                }
                if flags & CLONE_THREAD == 0 {
                    // A process sharing the address space (vfork, posix_spawn).
                    n = format!("{n} (shares memory)").into();
                }
                push(r.ts_ns, Body::ThreadStart { tid: child, name: n });
            }
            kind::TASK_EXIT => {
                let tid = a[0] as u32;
                self.freeing.remove(&tid);
                self.forget_free(tid);
                push(r.ts_ns, Body::ThreadExit { tid });
            }
            kind::TASK_RENAME => push(r.ts_ns, Body::ThreadRename { tid: a[0] as u32, name: name([a[1], a[2]]) }),
            kind::EXEC => {
                if a[1] != 0 {
                    // A process that shared the address space now has its
                    // own, with the program it executed: a child process.
                    let child = a[0] as u32;
                    push(r.ts_ns, Body::ThreadExit { tid: child });
                    push(r.ts_ns, Body::Fork { child, name: name([a[2], a[3]]) });
                } else {
                    // The target executed a new program: its whole address
                    // space was replaced, and a new epoch starts. The
                    // kernel maps the new program without system calls, so
                    // the next /proc snapshot brings it in.
                    self.brk = None;
                    self.attached.clear();
                    push(r.ts_ns, Body::unmap(0, u64::MAX));
                    push(r.ts_ns, Body::Exec { name: name([a[2], a[3]]) });
                }
            }
            kind::STACK_POINTER => push(r.ts_ns, Body::StackPointer { tid: r.tid, sp: a[0] }),
            // An allocation of the thread whose state the eBPF programs
            // lost (they counted it): it came between the thread's last
            // free and its next, which is then no repeat; and it returned
            // the block at `ret`, which another thread may have freed last.
            kind::ALLOC_LOST => {
                self.forget_free(r.tid);
                self.given(r.ret as u64);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(kind: u32, entry: u64, exit: u64, args: [u64; 6], ret: i64) -> Record {
        Record { kind, tid: 11, tgid: 10, flags: 0, entry_ns: entry, ts_ns: exit, args, ret }
    }

    fn run(t: &mut Translator, r: Record) -> Vec<Event> {
        let mut out = Vec::new();
        t.translate(&r, &mut out);
        out
    }

    /// What a call in progress will change, from its arguments alone.
    #[test]
    fn calls_in_progress_tell_what_they_change() {
        use PendingChange::{Attach, Break, Detach, Somewhere, Within};
        let of = |kind, args| pending_changes(kind, &args);
        let anonymous = MAP_ANONYMOUS | 2;
        assert_eq!(of(kind::MMAP, [0, 5000, 3, anonymous, 0]), [Somewhere(0x2000)]);
        assert_eq!(of(kind::MMAP, [0x7000, 5000, 3, anonymous, 0]), [Somewhere(0x2000)], "a hint");
        for fixed in [MAP_FIXED, MAP_FIXED_NOREPLACE] {
            assert_eq!(of(kind::MMAP, [0x7000, 5000, 3, anonymous | fixed, 0]), [Within(0x7000, 0x9000)]);
        }
        for kind in [kind::MUNMAP, kind::MPROTECT] {
            assert_eq!(of(kind, [0x7000, 1, 0, 0, 0]), [Within(0x7000, 0x8000)]);
        }
        let may_move = 1;
        let old = Within(0x7000, 0x9000);
        assert_eq!(of(kind::MREMAP, [0x7000, 0x2000, 0x1000, may_move, 0]), [old], "made smaller");
        assert_eq!(of(kind::MREMAP, [0x7000, 0x2000, 0x3000, may_move, 0]), [old, Somewhere(0x3000)]);
        let keeps = may_move | MREMAP_DONTUNMAP;
        assert_eq!(of(kind::MREMAP, [0x7000, 0x2000, 0x2000, keeps, 0]), [old, Somewhere(0x2000)]);
        let there = may_move | MREMAP_FIXED;
        assert_eq!(of(kind::MREMAP, [0x7000, 0x2000, 0x3000, there, 0x20000]), [old, Within(0x20000, 0x23000)]);
        assert_eq!(of(kind::BRK, [0x7001, 0, 0, 0, 0]), [Break(0x8000)]);
        assert_eq!(of(kind::MADVISE, [0x7000, 0x1000, 4, 0, 0]), []);
        assert_eq!(of(kind::MUNMAP, [0x7000, u64::MAX, 0, 0, 0]).len(), 1, "no overflow");
        assert_eq!(of(kind::SHMAT, [7, 0x7000, 0, 0, 0]), [Attach(7)]);
        assert_eq!(of(kind::SHMDT, [0x7000, 0, 0, 0, 0]), [Detach(0x7000)]);
    }

    /// Where the fake lookup below finds segment 5.
    const SEGMENT_AT: u64 = 0x7000_0000;

    /// A piece of System V segment `id` attached at `at`, as /proc shows it.
    fn piece(id: u64, at: u64, start: u64, end: u64, perms: &str) -> Vma {
        let perms = Perms::parse(perms).unwrap();
        let name: Arc<str> = format!("/SYSV{id:08x} (deleted)").into();
        let kind = classify(perms, id, Some(&name));
        Vma { start, end, perms, offset: start - at, dev: (0, 1), inode: id, name: Some(name), kind }
    }

    /// A lookup that finds segment 5 attached at `SEGMENT_AT`, 6 pages, and
    /// nothing else.
    fn segment_5(_: u32, at: u64, id: u64) -> Option<Vma> {
        (at == SEGMENT_AT && id == 5).then(|| piece(5, at, at, at + 0x6000, "rw-s"))
    }

    /// The mappings made and taken away among `events`: (time, start, end,
    /// the permissions or "unmap").
    fn told(events: &[Event]) -> Vec<(u64, u64, u64, String)> {
        let told = |e: &Event| match &e.body {
            Body::Map { vma, .. } => Some((e.ts_ns, vma.start, vma.end, vma.perms.to_string())),
            Body::Unmap { start, len, .. } => Some((e.ts_ns, *start, start + len, "unmap".into())),
            _ => None,
        };
        events.iter().filter_map(told).collect()
    }

    fn shmdt(entry: u64, at: u64) -> Record {
        rec(kind::SHMDT, entry, entry + 10, [at, 0, 0, 0, 0, 0], 0)
    }

    /// An attach is mapped whole, as the call's flags made it, and its
    /// detach takes away what is left of it there: the kernel leaves what
    /// the program mapped in its place, and what it moved elsewhere.
    #[test]
    fn a_segment_is_attached_and_detached_as_the_kernel_does() {
        let at = SEGMENT_AT;
        let mut t = Translator::new(None, |_, _| None).with_segments(segment_5);
        let m = run(&mut t, rec(kind::SHMAT, 100, 110, [5, 0, SHM_RDONLY, 0, 0, 0], at as i64));
        assert_eq!(told(&m), [(110, at, at + 0x6000, "r--s".into())]);
        let Body::Map { vma, stack } = &m.last().unwrap().body else { unreachable!() };
        assert_eq!((vma.inode, vma.dev, vma.offset, vma.kind), (5, (0, 1), 0, VmaKind::Shared));
        assert_eq!(vma.name.as_deref(), Some("/SYSV00000005 (deleted)"));
        assert_eq!(*stack, mlv_core::heap::NO_STACK, "no frames in this record");
        // Its third page unmapped, and anonymous memory mapped there; its
        // first two pages made writable; its last page moved elsewhere.
        let private = MAP_ANONYMOUS | 2;
        run(&mut t, rec(kind::MUNMAP, 200, 210, [at + 0x2000, 0x1000, 0, 0, 0, 0], 0));
        let fixed = [at + 0x2000, 0x1000, 3, private | MAP_FIXED, u64::MAX, 0];
        run(&mut t, rec(kind::MMAP, 300, 310, fixed, (at + 0x2000) as i64));
        run(&mut t, rec(kind::MPROTECT, 400, 410, [at, 0x2000, 3, 0, 0, 0], 0));
        let moved = [at + 0x5000, 0x1000, 0x1000, 1 | MREMAP_FIXED, 0x9000_0000, 0];
        run(&mut t, rec(kind::MREMAP, 500, 510, moved, 0x9000_0000));
        let d = run(&mut t, shmdt(600, at));
        assert_eq!(told(&d), [(600, at, at + 0x2000, "unmap".into()), (600, at + 0x3000, at + 0x5000, "unmap".into())]);
        assert!(told(&run(&mut t, shmdt(700, at))).is_empty(), "detached already");
        // Attached again over memory of its own (SHM_REMAP), then its end
        // made smaller where it is.
        run(&mut t, rec(kind::SHMAT, 800, 810, [5, at, 0o40000, 0, 0, 0], at as i64));
        run(&mut t, rec(kind::MREMAP, 900, 910, [at, 0x6000, 0x4000, 0, 0, 0], at as i64));
        assert_eq!(told(&run(&mut t, shmdt(1000, at))), [(1000, at, at + 0x4000, "unmap".into())]);
    }

    /// The size the kernel side gives is the one the segment was mapped
    /// with, whatever the program has done to the mapping since. One that
    /// the program detached before its mapping was read is told with that
    /// size alone; without it, neither its attach nor its detach is.
    #[test]
    fn a_segment_detached_before_it_is_read_is_told_by_its_size() {
        let at = SEGMENT_AT;
        let mut t = Translator::new(None, |_, _| None).with_segments(segment_5);
        // Mapped with 8 pages, of which /proc shows 6 by now.
        let m = run(&mut t, rec(kind::SHMAT, 100, 110, [5, 0, 0, 0x8000, 0, 0], at as i64));
        assert_eq!(told(&m), [(110, at, at + 0x8000, "rw-s".into())]);
        let Body::Map { vma, .. } = &m[0].body else { unreachable!() };
        assert_eq!((vma.name.as_deref(), vma.dev), (Some("/SYSV00000005 (deleted)"), (0, 1)));
        assert_eq!(told(&run(&mut t, shmdt(200, at))), [(200, at, at + 0x8000, "unmap".into())]);
        // Gone before it was read.
        let other = 0x5000_0000;
        let m = run(&mut t, rec(kind::SHMAT, 300, 310, [6, 0, 0, 0x3000, 0, 0], other as i64));
        assert_eq!(told(&m), [(310, other, other + 0x3000, "rw-s".into())]);
        let Body::Map { vma, .. } = &m[0].body else { unreachable!() };
        assert_eq!((vma.name.as_deref(), vma.dev, vma.inode), (Some(UNSEEN_SEGMENT), (0, 0), 6));
        assert_eq!(vma.attached_at(), Some(other));
        assert_eq!(told(&run(&mut t, shmdt(400, other))), [(400, other, other + 0x3000, "unmap".into())]);
        // Neither the size nor the mapping.
        assert!(told(&run(&mut t, rec(kind::SHMAT, 500, 510, [6, 0, 0, 0, 0, 0], other as i64))).is_empty());
        assert!(told(&run(&mut t, shmdt(600, other))).is_empty());
        // A translator without the lookup shows only what the size tells.
        let mut t = Translator::new(None, |_, _| None);
        assert!(told(&run(&mut t, rec(kind::SHMAT, 700, 710, [5, 0, 0, 0, 0, 0], at as i64))).is_empty());
    }

    /// Segments attached before tracing started are known from the mappings
    /// then; a forked child has them too, and a new program none.
    #[test]
    fn segments_attached_before_tracing_are_detached_too() {
        let at = 0x6000_0000;
        let maps = [
            piece(9, at, at, at + 0x1000, "r--s"),
            piece(9, at, at + 0x1000, at + 0x4000, "rw-s"),
            piece(9, at, at + 0x5000, at + 0x6000, "rw-s"),
            piece(3, at + 0x6000, at + 0x6000, at + 0x8000, "rw-s"),
        ];
        let mut t = Translator::new(None, |_, _| None).with_attached(&maps);
        let mut child = t.fork(50, None, None, None);
        let pieces = [(100, at, at + 0x4000, "unmap".into()), (100, at + 0x5000, at + 0x6000, "unmap".into())];
        assert_eq!(told(&run(&mut t, shmdt(100, at))), pieces);
        assert_eq!(told(&run(&mut child, shmdt(100, at))), pieces);
        let comm = u64::from_le_bytes(*b"worker\0\0");
        run(&mut t, rec(kind::EXEC, 0, 200, [10, 0, comm, 0, 0, 0], 0));
        assert!(told(&run(&mut t, shmdt(300, at + 0x6000))).is_empty(), "an exec detaches every segment");
        assert_eq!(told(&run(&mut child, shmdt(300, at + 0x6000))), [(300, at + 0x6000, at + 0x8000, "unmap".into())]);
    }

    #[test]
    fn a_forked_child_keeps_the_stacks_known_before_the_fork() {
        let parents = Asker::from(std::sync::mpsc::channel().0);
        let mut t = Translator::new(Some(0x55_0000_9000), |_, _| None).with_symbolizer(parents.clone());
        let mut out = Vec::new();
        let old = t.intern(&[0x401000, 0x402000], 10, &mut out);
        parents.named.sent([(old, 20)]);
        let late = t.intern(&[0x403000], 3_000_000_010, &mut out);
        let (tx, rx) = std::sync::mpsc::channel();
        // Forked between the two: the second stack is not in the child's
        // model (it comes after the fork in the parent's stream).
        let id = Identity { vdso: 0x7000, exe_inode: 42 };
        let mut c = t.fork(3_000_000_000, Some(tx.into()), Some(id), None);
        out.clear();
        assert_eq!(c.intern(&[0x401000, 0x402000], 3_000_000_100, &mut out), old, "the same id, announced already");
        assert!(out.is_empty());
        let again = c.intern(&[0x403000], 3_000_000_100, &mut out);
        assert!(again != late && again > late, "a new id, announced to the child");
        assert!(matches!(out[0].body, Body::Stack { id, .. } if id == again));
        // The names of the first stack were sent long before the fork: they
        // reached the parent's model in time and are not asked for again.
        // The child's symbolizer is told of the program first.
        c.send_names(None);
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            vec![Ask::Program(Some(id), None), Ask::Stack(again, vec![0x403000])]
        );
        assert_eq!(c.brk, Some(0x55_0000_9000));
        // A stack of the parent from before the fork, whose record is read only now.
        let from_before = t.intern(&[0x404000], 2_999_999_999, &mut out);
        assert_ne!(from_before, again, "two stacks in the child's model");
    }

    /// The child's model has the names that its parent's had at the fork. It asks for the
    /// others, however long ago their stacks were announced: naming one can take many seconds.
    /// The child's own children go by what it has.
    #[test]
    fn a_forked_child_asks_for_the_names_that_its_parent_lacked() {
        const SEC: u64 = 1_000_000_000;
        let parents = Asker::from(std::sync::mpsc::channel().0);
        let mut t = Translator::new(None, |_, _| None).with_symbolizer(parents.clone());
        let mut out = Vec::new();
        let [early, just_now, never] = [0x401000, 0x402000, 0x403000].map(|a| t.intern(&[a], 10, &mut out));
        let cut = t.intern_capped(&[0x404000, 0x405000], 1, 10, &mut out);
        parents.named.sent([(early, 3 * SEC), (just_now, 59 * SEC)]);
        let asked = |t: &mut Translator, rx: std::sync::mpsc::Receiver<Ask>| {
            t.send_names(None);
            let stack = |ask| match ask {
                Ask::Stack(id, _) => Some(id),
                Ask::Program(..) => None,
            };
            rx.try_iter().filter_map(stack).collect::<std::collections::BTreeSet<StackId>>()
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let childs = Asker::from(tx);
        let mut child = t.fork(60 * SEC, Some(childs.clone()), None, None);
        assert_eq!(asked(&mut child, rx), [just_now, never, cut].into());
        childs.named.sent([(just_now, 61 * SEC), (cut, 61 * SEC)]);
        let (tx, rx) = std::sync::mpsc::channel();
        let mut grandchild = child.fork(90 * SEC, Some(tx.into()), None, None);
        assert_eq!(asked(&mut grandchild, rx), [never].into());
    }

    /// An exec record says who the program is in args 4 and 5, a part the
    /// kernel side could not read being 0; one that knows neither part says
    /// nothing.
    #[test]
    fn an_exec_record_says_who_the_program_is() {
        let args = |vdso, exe_inode| [21, 0, 0, 0, vdso, exe_inode];
        let id = |vdso, exe_inode| Some(Identity { vdso, exe_inode });
        assert_eq!(exec_identity(&args(0x7fff_f7fb_e000, 42)), id(0x7fff_f7fb_e000, 42));
        assert_eq!(exec_identity(&args(0, 42)), id(0, 42));
        assert_eq!(exec_identity(&args(0x7fff_f7fb_e000, 0)), id(0x7fff_f7fb_e000, 0));
        assert_eq!(exec_identity(&args(0, 0)), None);
    }

    /// The new program's first records can be read before the exec's own
    /// record: its stacks keep their ids, while the replaced program's are
    /// announced again, under new ids, once the new program uses them.
    #[test]
    fn an_exec_forgets_only_the_stacks_first_seen_before_it() {
        let mut t = Translator::new(None, |_, _| None).with_source(Source::Agent);
        let mut out = Vec::new();
        let (old, old_cut) =
            (t.intern(&[0x401000], 10, &mut out), t.intern_capped(&[0x401000, 0x402000], 1, 20, &mut out));
        let (new, new_cut) =
            (t.intern(&[0x403000], 50, &mut out), t.intern_capped(&[0x403000, 0x404000], 1, 60, &mut out));
        t.program_started(50, None, None);
        out.clear();
        assert_eq!(t.intern(&[0x403000], 70, &mut out), new);
        assert_eq!(t.intern_capped(&[0x403000, 0x404000], 1, 70, &mut out), new_cut);
        assert!(out.is_empty(), "the new program's stacks are not announced again: {out:?}");
        let again = t.intern(&[0x401000], 70, &mut out);
        let again_cut = t.intern_capped(&[0x401000, 0x402000], 1, 70, &mut out);
        assert!(again > new_cut && again_cut > again, "new ids, never the old ones ({old}, {old_cut})");
        let announced: Vec<_> = out.iter().map(|e| e.body.clone()).collect();
        assert_eq!(
            announced,
            vec![
                Body::Stack { id: again, frames: vec![0x401000], cut: false },
                Body::Stack { id: again_cut, frames: vec![0x401000], cut: true },
            ]
        );
    }

    /// The symbolizer hears of a program's start before the stacks the
    /// program used, and after those of the program it replaced, whatever
    /// the order they were read in; what is not before the oldest record
    /// still unread waits for it.
    #[test]
    fn names_are_asked_for_in_the_order_the_process_did_things() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut t = Translator::new(None, |_, _| None).with_source(Source::Agent).with_symbolizer(tx);
        let mut out = Vec::new();
        let id = Identity { vdso: 0x7000, exe_inode: 42 };
        // The new program's first stack is read before its start, and the
        // replaced program's last one after it.
        let early = t.intern(&[0x403000], 60, &mut out);
        let start = 50;
        let late = t.intern(&[0x401000], 40, &mut out);
        t.program_started(start, Some(id), None);
        let later = t.intern(&[0x405000], 80, &mut out);
        // A record of time 70 is still unread.
        t.send_names(Some(70));
        let asked: Vec<Ask> = rx.try_iter().collect();
        assert_eq!(
            asked,
            vec![Ask::Stack(late, vec![0x401000]), Ask::Program(Some(id), None), Ask::Stack(early, vec![0x403000])]
        );
        t.send_names(None);
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), vec![Ask::Stack(later, vec![0x405000])]);
    }

    #[test]
    fn removals_take_the_entry_time_and_creations_the_exit_time() {
        let mut t = Translator::new(None, |_, _| None);
        let m = run(&mut t, rec(kind::MMAP, 100, 200, [0, 5000, 3, 0x22, u64::MAX, 0], 0x7f00_0000_0000));
        assert_eq!(m[0].ts_ns, 200);
        let Body::Map { vma: v, .. } = &m[0].body else { panic!() };
        assert_eq!((v.start, v.end, v.perms.to_string()), (0x7f00_0000_0000, 0x7f00_0000_2000, "rw-p".into()));
        let u = run(&mut t, rec(kind::MUNMAP, 300, 400, [0x7f00_0000_0000, 4096, 0, 0, 0, 0], 0));
        assert_eq!(u[0].ts_ns, 300);
        assert_eq!(u[0].body, Body::unmap(0x7f00_0000_0000, 4096));
    }

    #[test]
    fn file_mappings_are_named_when_the_descriptor_is_still_open() {
        let mut t = Translator::new(None, |_, fd| {
            (fd == 3).then(|| FileInfo { path: "/lib/libc.so.6".into(), dev: (8, 1), inode: 42 })
        });
        let m = run(&mut t, rec(kind::MMAP, 1, 2, [0, 8192, 5, 0x02, 3, 4096], 0x1000_0000));
        let Body::Map { vma: v, .. } = &m[0].body else { panic!() };
        assert_eq!(
            (v.display_name(), v.inode, v.offset, v.kind),
            ("/lib/libc.so.6", 42, 4096, mlv_core::VmaKind::Code)
        );
        let m = run(&mut t, rec(kind::MMAP, 1, 2, [0, 8192, 1, 0x02, 7, 0], 0x2000_0000));
        let Body::Map { vma: v, .. } = &m[0].body else { panic!() };
        assert_eq!((v.display_name(), v.kind), ("[file, fd 7]", mlv_core::VmaKind::ReadOnly));
    }

    #[test]
    fn brk_growth_and_shrinking_become_heap_changes() {
        let mut t = Translator::new(Some(0x55_0000_1000), |_, _| None);
        let grow = run(&mut t, rec(kind::BRK, 10, 20, [0x55_0002_2000, 0, 0, 0, 0, 0], 0x55_0002_2000));
        let Body::Map { vma: v, .. } = &grow[0].body else { panic!() };
        assert_eq!((v.start, v.end, v.display_name()), (0x55_0000_1000, 0x55_0002_2000, "[heap]"));
        let shrink = run(&mut t, rec(kind::BRK, 30, 40, [0x55_0001_0000, 0, 0, 0, 0, 0], 0x55_0001_0000));
        assert_eq!(shrink[0].ts_ns, 30);
        assert_eq!(shrink[0].body, Body::unmap(0x55_0001_0000, 0x12000));
        assert!(run(&mut t, rec(kind::BRK, 50, 60, [0, 0, 0, 0, 0, 0], 0x55_0001_0000)).is_empty(), "a query");
    }

    #[test]
    fn allocations_reallocs_and_frees() {
        let mut t = Translator::new(None, |_, _| None);
        let mut frames = [0u64; mlv_ebpf_common::ALLOC_WALK];
        frames[..3].copy_from_slice(&[0x401000, 0x402000, 0x403000]);
        let rec = |f, args, ret| AllocRecord {
            kind: kind::ALLOC,
            tid: 11,
            tgid: 10,
            func: f,
            entry_ns: 5,
            ts_ns: 6,
            args,
            ret,
            nframes: 3,
            _pad: 0,
            caller: 0,
            frames,
        };
        let mut out = Vec::new();
        t.translate_alloc(&rec(func::CALLOC, [4, 16, 0], 0x5000), &mut out);
        assert!(matches!(out[0].body, Body::Stack { id: 1, .. }), "a new stack is announced first");
        assert_eq!(out[1].body, Body::Alloc { addr: 0x5000, size: 64, stack: 1 });
        out.clear();
        t.translate_alloc(&rec(func::REALLOC, [0x5000, 128, 0], 0x6000), &mut out);
        assert_eq!(
            out,
            vec![Event {
                ts_ns: 6,
                tid: 11,
                src: Source::Ebpf,
                body: Body::Realloc { old: 0x5000, new: 0x6000, size: 128, begin_ns: 5, stack: 1 }
            }]
        );
        // realloc(p, 0) frees the block. One that fails leaves it, also
        // when the product of its sizes, 2 to the 64th, would be 0.
        let mut body = |f, args| {
            out.clear();
            t.translate_alloc(&rec(f, args, 0), &mut out);
            out.pop().expect("an event").body
        };
        let freed = Body::Realloc { old: 0x6000, new: 0, size: 0, begin_ns: 5, stack: 1 };
        assert_eq!(body(func::REALLOC, [0x6000, 0, 0]), freed);
        assert_eq!(body(func::REALLOCARRAY, [0x6000, 8, 0]), freed);
        let failed = |size| Body::Alloc { addr: 0, size, stack: 1 };
        assert_eq!(body(func::REALLOC, [0x6000, 1 << 60, 0]), failed(1 << 60));
        assert_eq!(body(func::REALLOCARRAY, [0x6000, 1 << 32, 1 << 32]), failed(u64::MAX));
        // A free of a block from before tracing: glibc's header gives 0x40 - 8.
        let f = run(&mut t, rec_free(0x7000, 0x41));
        assert_eq!(f[0].body, Body::Free { addr: 0x7000, size: Some(0x38), stack: mlv_core::heap::NO_STACK });
    }

    /// The kernel side walks one frame more than it keeps: a stack that
    /// fills the walk went deeper, and is cut and marked so; one that ends
    /// at the frames kept is whole, and another stack.
    #[test]
    fn a_stack_deeper_than_the_frames_kept_is_cut_and_marked() {
        let keep = mlv_ebpf_common::ALLOC_FRAMES;
        let mut t = Translator::new(None, |_, _| None);
        let mut out = Vec::new();
        let deep: Vec<u64> = (0..mlv_ebpf_common::ALLOC_WALK as u64).map(|i| 0x40_1000 + i).collect();
        let cut = t.intern(&deep, 1, &mut out);
        let whole = t.intern(&deep[..keep], 2, &mut out);
        assert_ne!(cut, whole, "two stacks");
        let stacks: Vec<_> = out.iter().map(|e| e.body.clone()).collect();
        assert_eq!(
            stacks,
            vec![
                Body::Stack { id: cut, frames: deep[..keep].to_vec(), cut: true },
                Body::Stack { id: whole, frames: deep[..keep].to_vec(), cut: false },
            ]
        );
        // Each is found again, deeper stacks cut the same way included.
        out.clear();
        let deeper: Vec<u64> = deep.iter().copied().chain([0x50_0000, 0x50_0001]).collect();
        assert_eq!(t.intern(&deeper, 3, &mut out), cut);
        assert_eq!(t.intern(&deep[..keep], 3, &mut out), whole);
        assert!(out.is_empty());
        // A caller put back after the first frame makes the stack one frame
        // longer than the walk, which can take it past what is kept.
        let fixed = with_caller(&deep[..keep], 0x60_0000).unwrap();
        t.intern(&fixed, 4, &mut out);
        let Body::Stack { frames, cut, .. } = &out[0].body else { panic!("{out:?}") };
        assert_eq!((frames.len(), *cut, frames[1]), (keep, true, 0x60_0000));
        // Live blocks keep fewer frames, and their walk one more.
        out.clear();
        let live = t.intern_capped(&deep[..mlv_ebpf_common::LIVE_WALK], mlv_ebpf_common::LIVE_FRAMES, 5, &mut out);
        let Body::Stack { id, frames, cut } = &out[0].body else { panic!("{out:?}") };
        assert_eq!((*id, frames.len(), *cut), (live, mlv_ebpf_common::LIVE_FRAMES, true));
        // An agent keeping more frames cuts later.
        let mut a = Translator::new(None, |_, _| None).with_source(Source::Agent).with_cap(32);
        out.clear();
        a.intern(&deep, 6, &mut out);
        assert!(matches!(&out[0].body, Body::Stack { frames, cut: false, .. } if frames.len() == deep.len()));
    }

    /// The program's own function can lie deep under those of Python's library, so such a
    /// stack is kept as far as the agent records it. The word for Python itself takes no
    /// function's place.
    #[test]
    fn a_stack_of_python_keeps_its_functions() {
        let mut t = Translator::new(None, |_, _| None).with_source(Source::Agent).with_cap(3);
        let mut kept = |frames: Vec<u64>| {
            let mut out = Vec::new();
            t.intern(&frames, 1, &mut out);
            let Body::Stack { frames, cut, .. } = &out[0].body else { panic!("{out:?}") };
            (frames.len(), *cut)
        };
        let functions = |n: u32| (1..=n).map(|code| python::Frame { code, instruction: Some(7) }.word());
        let c = |n: u64| (0..n).map(|i| 0x40_1000 + i);
        assert_eq!(kept(c(4).collect()), (3, true));
        assert_eq!(kept(c(2).chain(functions(20)).collect()), (22, false));
        assert_eq!(kept(functions(MOST_FRAMES as u32 + 1).collect()), (MOST_FRAMES, true));
        assert_eq!(kept([python::ITSELF].into_iter().chain(c(3)).collect()), (4, false));
        assert_eq!(kept([python::ITSELF].into_iter().chain(c(4)).collect()), (4, true));
    }

    #[test]
    fn a_caller_the_walk_skipped_goes_after_the_first_frame() {
        assert_eq!(with_caller(&[1, 3, 4], 2), Some(vec![1, 2, 3, 4]));
        assert_eq!(with_caller(&[1, 2, 3], 2), None, "the walk has it");
        assert_eq!(with_caller(&[1, 3], 0), None, "nothing read");
        assert_eq!(with_caller(&[], 2), None);
        assert_eq!(with_caller(&[1], 2), Some(vec![1, 2]));
    }

    fn rec_free(ptr: u64, header: u64) -> Record {
        rec(kind::FREE, 9, 9, [ptr, header, 0, 0, 0, 0], 0)
    }

    /// What `t` makes of a realloc of `old` to `size` bytes, entered at 5,
    /// that returned `new` at 6 (`old` 0: a new block).
    fn resized(t: &mut Translator, old: u64, size: u64, new: u64) -> Vec<(u64, Body)> {
        let mut out = Vec::new();
        t.translate_alloc_parts(func::REALLOC, 11, 5, 6, [old, size, 0], new, Callers::default(), &mut out);
        out.into_iter().map(|e| (e.ts_ns, e.body)).collect()
    }

    /// With a minimum size, what is reported of each block goes by the size
    /// it was asked for, from its allocation to its end.
    #[test]
    fn a_minimum_size_reports_blocks_whole_or_not_at_all() {
        const NONE: StackId = mlv_core::heap::NO_STACK;
        let mut t = Translator::new(None, |_, _| None).with_min_alloc(4096, true);
        let alloc = |addr, size| vec![(6, Body::Alloc { addr, size, stack: NONE })];
        let freed = |size| vec![Body::Free { addr: 0x6000, size, stack: NONE }];
        let bodies = |events: Vec<Event>| events.into_iter().map(|e| e.body).collect::<Vec<_>>();
        // Small, then grown to be reported, moved and resized.
        assert_eq!(resized(&mut t, 0, 100, 0x5000), []);
        assert_eq!(resized(&mut t, 0x5000, 200, 0x5000), []);
        assert_eq!(resized(&mut t, 0x5000, 4096, 0x6000), alloc(0x6000, 4096));
        let moved = Body::Realloc { old: 0x6000, new: 0x7000, size: 5000, begin_ns: 5, stack: NONE };
        assert_eq!(resized(&mut t, 0x6000, 5000, 0x7000), vec![(6, moved)]);
        // Made small, its end is reported, and nothing after it.
        assert_eq!(
            resized(&mut t, 0x7000, 4095, 0x7000),
            vec![(5, Body::Free { addr: 0x7000, size: None, stack: NONE })]
        );
        assert_eq!(run(&mut t, rec_free(0x7000, 0x1011)), [], "4095 bytes take a chunk of 0x1010");
        let ended = Body::Realloc { old: 0x7000, new: 0, size: 0, begin_ns: 5, stack: NONE };
        assert_eq!(resized(&mut t, 0, 4096, 0x7000), alloc(0x7000, 4096));
        assert_eq!(resized(&mut t, 0x7000, 0, 0), vec![(6, ended)]);
        // A block reported is freed, whatever the word before it says; a
        // wrong free of it is told where the chunk is no small block's.
        assert_eq!(resized(&mut t, 0, 9000, 0x6000), alloc(0x6000, 9000));
        assert_eq!(bodies(run(&mut t, rec_free(0x6000, 0))), freed(None));
        assert_eq!(run(&mut t, rec_free(0x5000, 0x71)), [], "a small block's");
        assert_eq!(bodies(run(&mut t, rec_free(0x6000, 0x2341))), freed(Some(0x2338)));
        t.headers = Headers::Some;
        assert_eq!(run(&mut t, rec_free(0x5000, 0x2341)), [], "no header");
        assert_eq!(bodies(run(&mut t, rec(kind::FREE, 9, 9, [0x6000, 0, 5000, 0, 0, 0], 0))), freed(Some(5000)));
    }

    /// The blocks from before tracing started are not known: their frees
    /// and moves are reported if they may have been large enough.
    #[test]
    fn a_minimum_size_reports_the_ends_of_older_large_blocks() {
        const NONE: StackId = mlv_core::heap::NO_STACK;
        let mut t = Translator::new(None, |_, _| None).with_min_alloc(4096, false);
        let bodies = |events: Vec<Event>| events.into_iter().map(|e| e.body).collect::<Vec<_>>();
        let freed = |addr, size| vec![Body::Free { addr, size: Some(size), stack: NONE }];
        assert_eq!(bodies(run(&mut t, rec_free(0x6000, 0x2341))), freed(0x6000, 0x2338));
        assert_eq!(run(&mut t, rec_free(0x7000, 0x71)), []);
        assert_eq!(run(&mut t, rec_free(0x7000, 0x7f12_3456_7890)), [], "a pointer, no header");
        let moved = Body::Realloc { old: 0x8000, new: 0x9000, size: 5000, begin_ns: 5, stack: NONE };
        assert_eq!(resized(&mut t, 0x8000, 5000, 0x9000), vec![(6, moved)]);
        assert_eq!(resized(&mut t, 0x7000, 100, 0x7000), []);
        // A forked child has the blocks of its parent, and a program that a
        // process executes none.
        let mut child = t.fork(50, None, None, None);
        assert_eq!(resized(&mut t, 0x9000, 0, 0).len(), 1);
        assert_eq!(run(&mut child, rec_free(0x9000, 0)).len(), 1);
        assert_eq!(resized(&mut child, 0, 5000, 0xa000).len(), 1);
        child.program_started(60, None, None);
        assert_eq!(run(&mut child, rec_free(0xa000, 0x1011)), []);
    }

    /// In state mode, the kernel side tells of a free if its list does not have the block. The
    /// block can then also be one that is left out for its size: no free of an unknown block,
    /// which would be a wrong one in a program traced from its start.
    #[test]
    fn a_minimum_size_leaves_out_small_blocks_in_state_mode_too() {
        let tells = |t: &mut Translator, r: Record| {
            let mut out = Vec::new();
            t.translate_unlisted_free(&r, &mut out);
            !out.is_empty()
        };
        let moved = |ptr| rec(kind::FREE, 9, 9, [ptr, 0, 0, 1, 0, 0], 0);
        let mut t = Translator::new(None, |_, _| None).with_min_alloc(4096, true);
        assert!(!tells(&mut t, rec_free(0x7000, 0x1011)), "4095 bytes take a chunk of 0x1010");
        assert!(!tells(&mut t, rec_free(0x7000, 0)), "a block of unknown size");
        assert!(tells(&mut t, rec_free(0x6000, 0x2341)), "a wrong free of a block that was large");
        // A block from before tracing started may have been large enough, and a heap walk
        // may have found it.
        let mut t = Translator::new(None, |_, _| None).with_min_alloc(4096, false);
        assert!(tells(&mut t, rec_free(0x6000, 0x2341)));
        assert!(!tells(&mut t, rec_free(0x7000, 0x71)));
        assert!(tells(&mut t, moved(0x8000)));
        t.program_started(60, None, None);
        assert!(!tells(&mut t, moved(0x8000)), "a program executed since has no older blocks");
        let mut t = Translator::new(None, |_, _| None);
        assert!(tells(&mut t, rec_free(0x7000, 0x71)) && tells(&mut t, moved(0x8000)), "without a minimum");
    }

    #[test]
    fn a_free_the_probe_reported_twice_is_taken_once() {
        let mut t = Translator::new(None, |_, _| None);
        assert_eq!(run(&mut t, rec_free(0x7000, 0x41)).len(), 1);
        // The same free, nothing in between: dropped, and counted, since a
        // double free in a row looks the same. The thread's first small free
        // repeated is glibc's own; a third report is a repeat.
        let twice = Body::Lost { loss: Loss::FirstFreeTwice, count: 1 };
        let repeat = Body::Lost { loss: Loss::RepeatedFree, count: 1 };
        let bodies = |events: Vec<Event>| events.into_iter().map(|e| e.body).collect::<Vec<_>>();
        assert_eq!(bodies(run(&mut t, rec_free(0x7000, 0x41))), std::slice::from_ref(&twice));
        assert_eq!(bodies(run(&mut t, rec_free(0x7000, 0x41))), std::slice::from_ref(&repeat));
        assert_eq!(t.repeated_frees, 2);
        // Allocated again and freed again: two frees.
        let mut out = Vec::new();
        let alloc = AllocRecord {
            kind: kind::ALLOC,
            tid: 11,
            tgid: 10,
            func: func::MALLOC,
            entry_ns: 9,
            ts_ns: 9,
            args: [48, 0, 0],
            ret: 0x7000,
            nframes: 0,
            _pad: 0,
            caller: 0,
            frames: [0; mlv_ebpf_common::ALLOC_WALK],
        };
        t.translate_alloc(&alloc, &mut out);
        assert_eq!(run(&mut t, rec_free(0x7000, 0x41)).len(), 1);
        // Another thread's free of the same block is its own.
        let mut other = rec_free(0x7000, 0x41);
        other.tid = 12;
        assert_eq!(run(&mut t, other).len(), 1);
        // Something else of the thread in between (a system call, a sample
        // of its stack pointer) does not make it a second free.
        run(&mut t, rec(kind::MADVISE, 1, 1, [0x9000, 4096, 4, 0, 0, 0], 0));
        assert_eq!(bodies(run(&mut t, rec_free(0x7000, 0x41))), [repeat]);
        assert_eq!(t.repeated_frees, 3);
        // A sized free calling the free that is probed too (mimalloc's
        // sized operator delete): the first, with its size, is kept.
        let mut out = Vec::new();
        t.translate_alloc(&alloc, &mut out);
        let sized = rec(kind::FREE, 9, 9, [0x7000, 0, 48, 0, 0, 0], 0);
        assert_eq!(
            run(&mut t, sized)[0].body,
            Body::Free { addr: 0x7000, size: Some(48), stack: mlv_core::heap::NO_STACK }
        );
        // That one is the same call, not a repeat: nothing is counted.
        assert!(run(&mut t, rec_free(0x7000, 0x41)).is_empty());
        assert_eq!(t.repeated_frees, 4);
        // Another thread's first free, reported twice, after a thread that
        // ended had its id: glibc's own again.
        let mut exit = rec(kind::TASK_EXIT, 9, 9, [12, 0, 0, 0, 0, 0], 0);
        exit.tid = 12;
        run(&mut t, exit);
        let mut other = rec_free(0x8000, 0x41);
        other.tid = 12;
        assert_eq!(run(&mut t, other).len(), 1);
        assert_eq!(bodies(run(&mut t, other)), [twice]);
        // An allocation whose state the eBPF programs lost came between:
        // the free of its block, at the same address, is its own.
        run(&mut t, rec(kind::ALLOC_LOST, 0, 9, [0; 6], 0));
        assert_eq!(
            bodies(run(&mut t, rec_free(0x7000, 0x41))),
            [Body::Free { addr: 0x7000, size: Some(0x38), stack: mlv_core::heap::NO_STACK }]
        );
    }

    /// A thread whose first frees are of blocks too large for its cache: the
    /// repeat comes with its first small one, and is no message of a double free
    /// that the program never made. A large block freed twice in a row is one.
    #[test]
    fn a_threads_first_small_free_comes_twice_after_large_ones() {
        let mut t = Translator::new(None, |_, _| None);
        let bodies = |events: Vec<Event>| events.into_iter().map(|e| e.body).collect::<Vec<_>>();
        let twice = Body::Lost { loss: Loss::FirstFreeTwice, count: 1 };
        let repeat = Body::Lost { loss: Loss::RepeatedFree, count: 1 };
        // A block with a mapping of its own, and one just past the cache.
        for (addr, header) in [(0x7f00_0010, 0x10_1002), (0x7000, 0x421)] {
            assert_eq!(run(&mut t, rec_free(addr, header)).len(), 1);
        }
        assert_eq!(bodies(run(&mut t, rec_free(0x7000, 0x421))), std::slice::from_ref(&repeat));
        // The largest that the cache takes.
        assert_eq!(run(&mut t, rec_free(0x8000, 0x411)).len(), 1);
        assert_eq!(bodies(run(&mut t, rec_free(0x8000, 0x411))), [twice]);
        assert_eq!(run(&mut t, rec_free(0x9000, 0x41)).len(), 1);
        assert_eq!(bodies(run(&mut t, rec_free(0x9000, 0x41))), [repeat]);
    }

    /// glibc's free_sized calls free, which is probed too: a sized free comes as
    /// two records, the second without the size, and is one call. When it is
    /// the thread's first, the inner free sets up the thread's cache and starts
    /// over: that third record is counted as glibc's own, not as a repeated
    /// free, which would tell of a double free the program never made.
    #[test]
    fn a_first_sized_free_reported_again_is_glibcs_own() {
        let mut t = Translator::new(None, |_, _| None);
        let bodies = |events: Vec<Event>| events.into_iter().map(|e| e.body).collect::<Vec<_>>();
        let sized = rec(kind::FREE, 9, 9, [0x7000, 0x41, 48, 0, 0, 0], 0);
        assert_eq!(
            bodies(run(&mut t, sized)),
            [Body::Free { addr: 0x7000, size: Some(48), stack: mlv_core::heap::NO_STACK }]
        );
        assert!(run(&mut t, rec_free(0x7000, 0x41)).is_empty(), "the inner call is the same free");
        let twice = Body::Lost { loss: Loss::FirstFreeTwice, count: 1 };
        assert_eq!(bodies(run(&mut t, rec_free(0x7000, 0x41))), [twice]);
        // Freed again in a row after that: a repeat.
        assert_eq!(bodies(run(&mut t, sized)), [Body::Lost { loss: Loss::RepeatedFree, count: 1 }]);
        // A later sized free, its inner call, then another free of the block
        // in a row: the last is a repeat.
        run(&mut t, rec(kind::ALLOC_LOST, 0, 9, [0; 6], 0x7000));
        assert_eq!(run(&mut t, sized).len(), 1);
        assert!(run(&mut t, rec_free(0x7000, 0x41)).is_empty());
        assert_eq!(bodies(run(&mut t, rec_free(0x7000, 0x41))), [Body::Lost { loss: Loss::RepeatedFree, count: 1 }]);
    }

    /// A block one thread frees and another is given at the same address,
    /// as glibc does when one thread hands blocks to another: thread 12
    /// allocates, thread 11 frees, and malloc gives 12 the same block back.
    /// Each free is a call of its own, also when the allocation that gave
    /// the block out lost its state in the eBPF programs (it says what it
    /// returned); the same free reported twice is still taken once.
    #[test]
    fn a_block_handed_from_thread_to_thread_is_freed_each_time() {
        let alloc = |ts: u64| AllocRecord {
            kind: kind::ALLOC,
            tid: 12,
            tgid: 10,
            func: func::MALLOC,
            entry_ns: ts,
            ts_ns: ts,
            args: [64, 0, 0],
            ret: 0x7000,
            nframes: 0,
            _pad: 0,
            caller: 0,
            frames: [0; mlv_ebpf_common::ALLOC_WALK],
        };
        let free = |ts: u64| rec(kind::FREE, ts, ts, [0x7000, 0x51, 0, 0, 0, 0], 0);
        let mut t = Translator::new(None, |_, _| None);
        let mut out = Vec::new();
        for round in 0..3u64 {
            let ts = 1000 + 10 * round;
            t.translate_alloc(&alloc(ts), &mut out);
            out.extend(run(&mut t, free(ts + 5)));
        }
        // Given out again by an allocation whose state was lost.
        let mut lost = rec(kind::ALLOC_LOST, 0, 1040, [0; 6], 0x7000);
        lost.tid = 12;
        out.extend(run(&mut t, lost));
        out.extend(run(&mut t, free(1045)));
        let frees = out.iter().filter(|e| matches!(e.body, Body::Free { .. })).count();
        assert_eq!(frees, 4, "{out:?}");
        assert!(!out.iter().any(|e| matches!(e.body, Body::Lost { .. })), "{out:?}");
        let mut model = mlv_core::Model::default();
        out.iter().for_each(|e| model.apply_ref(e));
        assert_eq!(model.heap().total().live_count, 0);
        assert_eq!(model.ledger().message_count(), 0);
        // The same free reported twice, with no allocation between, is
        // still one call.
        let bodies = |events: Vec<Event>| events.into_iter().map(|e| e.body).collect::<Vec<_>>();
        assert_eq!(bodies(run(&mut t, free(1050))), [Body::Lost { loss: Loss::RepeatedFree, count: 1 }]);
    }

    #[test]
    fn threads_and_their_stacks() {
        let mut t = Translator::new(None, |_, _| None);
        let comm = u64::from_le_bytes(*b"worker\0\0");
        let start = run(&mut t, rec(kind::TASK_NEW, 0, 5, [12, CLONE_VM | CLONE_THREAD, comm, 0, 0, 0], 0));
        assert_eq!(start[0].body, Body::ThreadStart { tid: 12, name: "worker".into() });
        let st = run(
            &mut t,
            rec(kind::CLONE3, 4, 6, [CLONE_VM | CLONE_THREAD, 0x7000_0000, 0x80_0000, 0x7080_0640, 0, 0], 12),
        );
        assert_eq!(st[0].body, Body::ThreadStack { tid: 12, start: 0x7000_0000, end: 0x7080_0000, tls: 0x7080_0640 });
        let vfork = run(&mut t, rec(kind::TASK_NEW, 0, 7, [13, CLONE_VM, comm, 0, 0, 0], 0));
        assert_eq!(vfork[0].body, Body::ThreadStart { tid: 13, name: "worker (shares memory)".into() });
    }

    #[test]
    fn forks_and_spawned_programs_are_child_processes() {
        let mut t = Translator::new(None, |_, _| None);
        let comm = |s: &[u8; 8]| u64::from_le_bytes(*s);
        // fork(): neither CLONE_VM nor CLONE_THREAD.
        let fork = run(&mut t, rec(kind::TASK_NEW, 0, 5, [20, 0x11, comm(b"server\0\0"), 0, 0, 0], 0));
        assert_eq!(fork.len(), 1);
        assert_eq!(fork[0].body, Body::Fork { child: 20, name: "server".into() });
        // posix_spawn: a process sharing the memory until it executes ls.
        let exec = run(&mut t, rec(kind::EXEC, 0, 9, [21, 1, comm(b"ls\0\0\0\0\0\0"), 0, 0, 0], 0));
        let bodies: Vec<_> = exec.into_iter().map(|e| e.body).collect();
        assert_eq!(bodies, vec![Body::ThreadExit { tid: 21 }, Body::Fork { child: 21, name: "ls".into() }]);
        // The target itself executes a program: its memory is gone, and a
        // new epoch starts.
        let exec = run(&mut t, rec(kind::EXEC, 0, 10, [10, 0, comm(b"worker\0\0"), 0, 0, 0], 0));
        let bodies: Vec<_> = exec.into_iter().map(|e| e.body).collect();
        assert_eq!(bodies, vec![Body::unmap(0, u64::MAX), Body::Exec { name: "worker".into() }]);
    }

    #[test]
    fn changes_of_the_address_space_carry_their_call_stack() {
        let mut t = Translator::new(None, |_, _| None);
        let mut out = Vec::new();
        let r = rec(kind::MMAP, 1, 2, [0, 4096, 3, 0x22, u64::MAX, 0], 0x7000_0000);
        let mut walked = Walked { frames: vec![0x7f10, 0x5510], cut: false };
        t.translate_with_stack(&r, &walked, &mut out);
        let [Event { body: Body::Stack { id, frames, cut }, .. }, Event { body: Body::Map { stack, .. }, .. }] =
            &out[..]
        else {
            panic!("{out:?}")
        };
        assert_eq!((id, stack, frames.as_slice(), cut), (&1, &1, &[0x7f10, 0x5510][..], &false), "odd ids for eBPF");
        // The same frames where nothing tells who called the last is another stack.
        out.clear();
        walked.cut = true;
        let r = rec(kind::MUNMAP, 3, 4, [0x7000_0000, 4096, 0, 0, 0, 0], 0);
        t.translate_with_stack(&r, &walked, &mut out);
        assert_eq!(out[0].body, Body::Stack { id: 3, frames: vec![0x7f10, 0x5510], cut: true });
        assert_eq!(out[1].body, Body::Unmap { start: 0x7000_0000, len: 4096, stack: 3 });
        // Longer than what is kept, it is cut there, once.
        out.clear();
        walked.frames = (1..=1 + mlv_ebpf_common::ALLOC_FRAMES as u64).collect();
        t.translate_with_stack(&r, &walked, &mut out);
        let Body::Stack { frames, cut: true, .. } = &out[0].body else { panic!("{out:?}") };
        assert_eq!(frames.len(), mlv_ebpf_common::ALLOC_FRAMES);
    }

    #[test]
    fn the_agent_numbers_its_stacks_apart_and_says_where_the_break_was() {
        let mut t = Translator::new(None, |_, _| None).with_source(Source::Agent);
        let mut out = Vec::new();
        // sbrk(0x2000) at a break the allocator had moved to 0x55_0001_0000.
        let r = rec(kind::BRK, 1, 2, [0x55_0001_2000, 0x55_0001_0000, 0, 0, 0, 0], 0x55_0001_2000);
        t.translate_with_stack(&r, &[0x5510][..], &mut out);
        let Body::Map { vma, stack } = &out[1].body else { panic!("{out:?}") };
        assert_eq!((vma.start, vma.end, vma.display_name(), *stack), (0x55_0001_0000, 0x55_0001_2000, "[heap]", 2));
        assert_eq!(out[1].src, Source::Agent);
    }
}
