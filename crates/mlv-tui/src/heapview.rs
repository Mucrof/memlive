//! Views of the allocator layer: allocation sites, arenas with their
//! fragmentation and bloat, and comparison with a baseline. Everything here is
//! computed from the model on demand.

use std::collections::HashMap;
use std::sync::Arc;

use mlv_core::arena::ArenaId;
use mlv_core::chunks::ArenaUse;
use mlv_core::heap::{
    Allocation, FastMap, Heap, HeapError, HeapErrorKind, HeldBy, Lifetimes, StackId, holding_thread, stackless,
};
use mlv_core::walk::MallocReport;
use mlv_core::{Model, Vma};

use crate::app::KeptBlocks;
use crate::history::Trend;
use mlv_core::site::SiteRule;
use mlv_core::stacks::SourceRef;

/// What solo mode keeps: everything else is dimmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Solo {
    Site(String),
    Thread(u32),
    /// What one keeper of memory keeps alive, as a leak scan found it.
    Kept(Arc<KeptBlocks>),
}

/// What stands for call stack `stack` where it has no names.
fn unnamed(heap: &Heap, stack: StackId) -> String {
    let why = if heap.names_to_come() { "looking up names…" } else { "names not recorded" };
    format!("(stack #{stack}, {why})")
}

/// The name of the site of `stack`, or a placeholder where names are not
/// known. Split by line (`L` in the Sites tab), a function at each of
/// its lines is a site of its own (see `mlv_core::site`).
pub fn site_name(heap: &Heap, stack: StackId) -> String {
    match heap.stack(stack) {
        None => stackless(stack).map_or_else(|| format!("(stack #{stack})"), String::from),
        Some(st) if st.site().is_some() => st.site_label().map(String::from).unwrap_or_default(),
        Some(st) if !st.frames.is_empty() && !st.is_named() => unnamed(heap, stack),
        _ => format!("(stack #{stack})"),
    }
}

pub use mlv_core::heap::untraced;

/// The program that the process runs, and since when, if memlive does not trace
/// its allocations: one that it executed, and that the agent is not in. The
/// figures of the heap are then those of the program before. With eBPF, tracing
/// starts anew at the very time of an exec.
pub fn untraced_program(model: &Model) -> Option<&(u64, Arc<str>)> {
    let (since, execs) = (model.heap().since_ns?, model.execs());
    let by_ebpf = execs.iter().any(|(at, _)| *at == since);
    execs.last().filter(|(at, _)| *at > since && !by_ebpf && !model.vmas().any(Vma::is_the_agents))
}

/// Whether memlive traces the allocations of the program that the process runs.
pub fn is_traced(model: &Model) -> bool {
    model.heap().since_ns.is_some() && untraced_program(model).is_none()
}

/// What the latest heap walk read of malloc's records: none where it walked the
/// heap of the program before an [`untraced_program`].
pub fn malloc_report(model: &Model) -> Option<&Arc<MallocReport>> {
    let since = untraced_program(model).map(|(at, _)| *at);
    model.heap().malloc.as_ref().filter(|report| since.is_none_or(|at| report.ts_ns > at))
}

/// Who holds a block, as the map colors cells: its site, by an index into
/// the names a [`Holders`] keeps, or its thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    Site(u32),
    Thread(u32),
    /// Counting by thread: blocks a heap walk found, of no known thread.
    /// glibc's per-thread caches count here too: the walk tells their
    /// thread, but no allocation of that thread made them.
    Untraced,
}

/// What [`Holders`] counts blocks by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CountBy {
    Site,
    Thread,
}

/// What [`Holders::count`] found in a range.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// The holder with the most bytes, and its bytes. Of equals, the one
    /// whose first block comes first.
    pub top: Option<(Holder, u64)>,
    /// Bytes of the blocks counted: all of the range's live blocks, or in
    /// solo mode the chosen ones.
    pub bytes: u64,
}

/// A site's name, and whether it stands for blocks a heap walk found.
struct SiteName {
    name: Arc<str>,
    untraced: bool,
}

/// Stacks numbered below this find their site in a list; others, as the
/// stacks of blocks a heap walk found, numbered from the top, in a map.
/// Collectors number stacks from 1 up.
const LISTED_STACKS: usize = 1 << 16;

/// A stack whose site is not looked up yet.
const NOT_LOOKED_UP: u32 = u32::MAX;

/// Counts the live bytes of ranges by who holds them, so that a cell is
/// drawn as the site or thread with the most bytes in it: thirty 64-byte
/// blocks of one site outweigh a 1 KiB block of another.
///
/// A site is a function that allocates, and its call stacks count together,
/// since they share its name and its color. A stack's site is looked up
/// once and kept, so one `Holders` serves all the cells of a frame. In solo
/// mode only the blocks the solo chooses are counted.
///
/// The heap keeps each group of 64 pages' live bytes by stack and by thread
/// ([`Heap::for_each_holding`]): a cell of 256 KiB or more costs an entry
/// per stack or thread of each group it covers, and blocks are visited
/// only where it covers a group in part. Those tallies do not hold a
/// thread's bytes by stack, so a solo of the other kind than the mode (a
/// thread soloed in the site mode, a site in the thread mode), or one that
/// lists blocks, visits every block of the cell. An entry or a block costs a
/// few list lookups: its
/// stack's site by the stack's number, and its holder's bytes by a number
/// given to each holder as it is first met.
pub struct Holders<'h> {
    heap: &'h Heap,
    by: CountBy,
    /// The solo's site, by its index, or its thread.
    solo: Option<Holder>,
    /// The blocks that a solo lists, and how many of them come before the block
    /// asked about last.
    kept: Option<Arc<KeptBlocks>>,
    passed: usize,
    /// Each stack's site, as an index into `sites`, by the stack's number
    /// ([`NOT_LOOKED_UP`] if not yet); past [`LISTED_STACKS`], `far_sites`.
    site_of: Vec<u32>,
    far_sites: FastMap<StackId, u32>,
    sites: Vec<SiteName>,
    by_name: HashMap<Arc<str>, u32>,
    /// Counting by thread: each holder met, by its number, and the numbers
    /// of threads (0 for blocks of no known thread, whose tid no thread
    /// has).
    threads: Vec<u32>,
    thread_index: FastMap<u32, u32>,
    /// Bytes counted for each holder (a site's index, or a thread's number)
    /// in the range counted last, and the holders met there, in the order
    /// first met.
    bytes: Vec<u64>,
    met: Vec<u32>,
    /// The holders that share the most bytes of the range counted last.
    tied: Vec<u32>,
}

impl<'h> Holders<'h> {
    pub fn new(heap: &'h Heap, by: CountBy, solo: Option<&Solo>) -> Holders<'h> {
        let mut h = Holders {
            heap,
            by,
            solo: None,
            kept: None,
            passed: 0,
            site_of: Vec::new(),
            far_sites: FastMap::default(),
            sites: Vec::new(),
            by_name: HashMap::new(),
            threads: Vec::new(),
            thread_index: FastMap::default(),
            bytes: Vec::new(),
            met: Vec::new(),
            tied: Vec::new(),
        };
        match solo {
            None => {}
            Some(Solo::Site(name)) => h.solo = Some(Holder::Site(h.intern(name.as_str().into(), false))),
            Some(Solo::Thread(tid)) => h.solo = Some(Holder::Thread(*tid)),
            Some(Solo::Kept(kept)) => h.kept = Some(kept.clone()),
        }
        h
    }

    fn intern(&mut self, name: Arc<str>, untraced: bool) -> u32 {
        if let Some(&i) = self.by_name.get(&name) {
            return i;
        }
        let i = self.sites.len() as u32;
        self.by_name.insert(name.clone(), i);
        self.sites.push(SiteName { name, untraced });
        i
    }

    /// The site of `stack`, as an index into the names.
    #[inline]
    fn site(&mut self, stack: StackId) -> u32 {
        let n = stack as usize;
        if n < LISTED_STACKS
            && let Some(&i) = self.site_of.get(n)
            && i != NOT_LOOKED_UP
        {
            return i;
        }
        if n >= LISTED_STACKS
            && let Some(&i) = self.far_sites.get(&stack)
        {
            return i;
        }
        let i = self.intern(site_name(self.heap, stack).into(), untraced(stack));
        if n < LISTED_STACKS {
            if self.site_of.len() <= n {
                self.site_of.resize(n + 1, NOT_LOOKED_UP);
            }
            self.site_of[n] = i;
        } else {
            self.far_sites.insert(stack, i);
        }
        i
    }

    /// The number of the holder of `al`, by what this counts by: its site's
    /// index, or its thread's number.
    fn holder_of(&mut self, al: &Allocation) -> u32 {
        match self.by {
            CountBy::Site => self.site(al.stack),
            CountBy::Thread => self.thread(holding_thread(al)),
        }
    }

    /// The number of the holder of the bytes the heap tallies under `key`:
    /// a stack's site's index, or a thread's number.
    #[inline]
    fn holder_by_key(&mut self, key: u32) -> u32 {
        match self.by {
            CountBy::Site => self.site(key),
            CountBy::Thread => self.thread(key),
        }
    }

    /// The number of thread `tid`, 0 standing for blocks of no known thread
    /// ([`holding_thread`]).
    fn thread(&mut self, tid: u32) -> u32 {
        match self.thread_index.get(&tid) {
            Some(&i) => i,
            None => {
                let i = self.threads.len() as u32;
                self.threads.push(tid);
                self.thread_index.insert(tid, i);
                i
            }
        }
    }

    /// The holder numbered `i`.
    #[inline]
    fn holder(&self, i: u32) -> Holder {
        match self.by {
            CountBy::Site => Holder::Site(i),
            CountBy::Thread => match self.threads[i as usize] {
                0 => Holder::Untraced,
                tid => Holder::Thread(tid),
            },
        }
    }

    /// Whether solo mode keeps `al`, the block at `addr`: a block of the solo's
    /// site, a traced block of its thread, or one that it lists.
    fn keeps(&mut self, addr: u64, al: &Allocation) -> bool {
        if let Some(kept) = &self.kept {
            return kept.has(addr, al.born_ns, &mut self.passed);
        }
        match self.solo {
            None => true,
            Some(Holder::Site(i)) => self.site(al.stack) == i,
            Some(Holder::Thread(tid)) => al.tid == tid && !untraced(al.stack),
            Some(Holder::Untraced) => untraced(al.stack),
        }
    }

    /// What the heap's tallies count by, when they can tell what this
    /// counts: the solo, if any, is a holder of the kind counted. A traced
    /// block of thread 0 counts under no thread there, so its solo needs
    /// the blocks.
    fn tallied(&self) -> Option<HeldBy> {
        match (self.by, self.solo) {
            _ if self.kept.is_some() => None,
            (CountBy::Site, None | Some(Holder::Site(_))) => Some(HeldBy::Stack),
            (CountBy::Thread, None) => Some(HeldBy::Thread),
            (CountBy::Thread, Some(Holder::Thread(tid))) if tid != 0 => Some(HeldBy::Thread),
            _ => None,
        }
    }

    /// Counts `bytes` for the holder numbered `i`.
    #[inline]
    fn add(&mut self, i: u32, bytes: u64) {
        let i = i as usize;
        if self.bytes.len() <= i {
            self.bytes.resize(i + 1, 0);
        }
        if self.bytes[i] == 0 {
            self.met.push(i as u32);
        }
        self.bytes[i] += bytes;
    }

    /// Counts the live blocks of `[start, end)`, each by its bytes there:
    /// from the heap's tallies where they can tell, from the blocks
    /// otherwise.
    pub fn count(&mut self, start: u64, end: u64) -> Held {
        let tallied = self.tallied();
        self.count_from(start, end, tallied)
    }

    /// As [`Holders::count`], from the heap's tallies by `tallied`, or with
    /// `None` from the blocks one by one.
    fn count_from(&mut self, start: u64, end: u64, tallied: Option<HeldBy>) -> Held {
        let heap = self.heap;
        match tallied {
            Some(by) => heap.for_each_holding(start, end, by, |key, bytes| {
                let i = self.holder_by_key(key);
                if self.solo.is_none_or(|solo| self.holder(i) == solo) {
                    self.add(i, bytes);
                }
            }),
            None => heap.for_each_part(start, end, |a, al, bytes| {
                if self.keeps(a, al) {
                    let i = self.holder_of(al);
                    self.add(i, bytes);
                }
            }),
        }
        let mut held = Held::default();
        if let Some(most) = self.met.iter().map(|&i| self.bytes[i as usize]).max() {
            held.bytes = self.met.iter().map(|&i| self.bytes[i as usize]).sum();
            self.tied.clear();
            self.tied.extend(self.met.iter().copied().filter(|&i| self.bytes[i as usize] == most));
            // Of equals, the one whose first block comes first: met first
            // when the blocks were visited in address order, else found by
            // looking at the blocks until one of theirs.
            let top = match (self.tied.as_slice(), tallied) {
                ([one], _) | ([one, ..], None) => *one,
                _ => self.first_of_tied(start, end),
            };
            held.top = Some((self.holder(top), most));
        }
        for &i in &self.met {
            self.bytes[i as usize] = 0;
        }
        self.met.clear();
        held
    }

    /// Of the holders tied for the most bytes of `[start, end)`, the one
    /// whose first block there comes first.
    fn first_of_tied(&mut self, start: u64, end: u64) -> u32 {
        let heap = self.heap;
        for (a, al) in heap.overlapping(start, end) {
            if self.keeps(a, al) {
                let i = self.holder_of(al);
                if self.tied.contains(&i) {
                    return i;
                }
            }
        }
        self.tied[0]
    }

    /// The address of the first block of `[start, end)` that solo mode
    /// keeps, in address order: any block without a solo. A block that
    /// reaches into the range starts before `start`. It visits the blocks
    /// up to that one.
    pub fn first_kept(&mut self, start: u64, end: u64) -> Option<u64> {
        let heap = self.heap;
        heap.overlapping(start, end).find(|(a, al)| self.keeps(*a, al)).map(|(a, _)| a)
    }

    /// The block counted with the most bytes in `[start, end)`, the first of
    /// equals: of all its blocks, or in solo mode of the chosen ones. It
    /// visits every block there.
    pub fn largest(&mut self, start: u64, end: u64) -> Option<(u64, Allocation)> {
        let (heap, mut best, mut most) = (self.heap, None, 0);
        heap.for_each_part(start, end, |a, al, bytes| {
            if bytes > most && self.keeps(a, al) {
                (most, best) = (bytes, Some((a, *al)));
            }
        });
        best
    }

    /// The name of site `i`.
    pub fn name(&self, i: u32) -> &Arc<str> {
        &self.sites[i as usize].name
    }

    /// Whether site `i` stands for blocks a heap walk found.
    pub fn is_untraced(&self, i: u32) -> bool {
        self.sites[i as usize].untraced
    }
}

/// Who made a change of the address space whose call stack is `stack`, in
/// words: the function of its call site (see [`Model::call_site`]) with its
/// file and line, or what else is known.
pub fn call_site_name(model: &Model, stack: StackId) -> String {
    match model.heap().stack(stack) {
        None if stack == mlv_core::heap::NO_STACK => "(no call stack)".into(),
        None => format!("(stack #{stack})"),
        Some(st) if !st.is_named() => unnamed(model.heap(), stack),
        Some(_) => match (model.call_site(stack), call_site_key(model, stack)) {
            (Some(site), Some(_)) if !site.function.starts_with("0x") => line_text(site, true),
            (_, Some(name)) => short_name(&name).to_string(),
            (_, None) => "ld.so or libc".into(),
        },
    }
}

/// A function of a call stack in words: its name without its arguments,
/// with `inlined`, "(inlined)" if the compiler inlined it into its caller,
/// and the last part of its file with its line, where known:
/// "make_node (inlined) node.h:12".
pub fn line_text(l: SourceRef<'_>, inlined: bool) -> String {
    let mut text = short_name(l.function).to_string();
    if inlined && l.inlined {
        text.push_str(" (inlined)");
    }
    if let Some(at) = location(l) {
        text.push(' ');
        text.push_str(&at);
    }
    text
}

/// Where a function of a call stack is: the last part of its file and its
/// line, "node.h:12", or the file alone where the line is not known. Nothing
/// for a frame that is told by its place, "libc.so.6+0x9cf2", which has the
/// file already.
pub fn location(l: SourceRef<'_>) -> Option<String> {
    let file = l.file?;
    let file = file.rsplit('/').next().unwrap_or(file);
    if l.function.strip_prefix(file).is_some_and(|rest| rest.starts_with("+0x")) {
        return None;
    }
    Some(if l.line > 0 { format!("{file}:{}", l.line) } else { file.to_string() })
}

/// The site of `stack` in words, as the inspector shows it under a block:
/// as [`line_text`] writes it once named, the placeholders of
/// [`site_name`] before.
pub fn site_text(heap: &Heap, stack: StackId) -> String {
    match heap.stack(stack).and_then(|st| st.site_line()) {
        Some(site) => line_text(site, true),
        None => short_name(&site_name(heap, stack)).to_string(),
    }
}

/// The function of the call site of `stack` (see [`Model::call_site`]),
/// named as allocation sites are, so that code that both allocates and
/// maps memory has one color in the site mode. An older recording has the
/// address of a function that has no name: its file says more.
pub fn call_site_key(model: &Model, stack: StackId) -> Option<String> {
    let st = model.heap().stack(stack)?;
    let site = model.call_site(stack)?;
    let name = site.function;
    if !name.starts_with("0x") {
        return Some(name.to_string());
    }
    let pc = st.frames.get(site.frame).copied().unwrap_or_default();
    let file = model.vma_at(pc.saturating_sub(1)).and_then(|v| v.name.as_deref());
    Some(match file {
        Some(f) => format!("{} ({name})", f.rsplit('/').next().unwrap_or(f)),
        None => name.to_string(),
    })
}

pub use mlv_core::symbols::short_name;

/// One row of the Sites tab: every stack with the same site, together.
#[derive(Clone, Debug, Default)]
pub struct SiteRow {
    pub name: String,
    pub live_bytes: u64,
    pub live_count: u64,
    pub allocs: u64,
    pub frees: u64,
    pub allocated_bytes: u64,
    /// Live bytes now minus at the baseline, if there is one.
    pub growth: Option<i64>,
    /// Stacks of this site, for the inspector.
    pub stacks: usize,
    /// How long its freed blocks lived, and how many were temporary.
    pub lifetimes: Lifetimes,
    /// How its live bytes went up to the playhead, when known.
    pub trend: Option<Trend>,
}

/// The trend of every site at a moment, by name.
pub type Trends = HashMap<String, Trend>;

/// How long a wrong free waits before it is shown: one that came before
/// its block's allocation (another thread's ring read later) is taken back
/// by the heap within that time.
pub const ERROR_SETTLE_NS: u64 = 1_000_000_000;

/// The wrong frees of `heap` at least [`ERROR_SETTLE_NS`] older than `now`,
/// oldest first.
pub fn settled_errors(heap: &Heap, now: u64) -> impl Iterator<Item = &HeapError> {
    heap.errors().iter().filter(move |e| e.ts_ns.saturating_add(ERROR_SETTLE_NS) <= now)
}

/// How many wrong frees `heap` found that are settled at `now`.
pub fn settled_error_count(heap: &Heap, now: u64) -> u64 {
    let pending = heap.errors().iter().filter(|e| e.ts_ns.saturating_add(ERROR_SETTLE_NS) > now).count();
    heap.error_count().saturating_sub(pending as u64)
}

/// A wrong free in words.
pub fn error_summary(e: &HeapError) -> String {
    let call = if e.realloc { "realloc" } else { "free" };
    match &e.kind {
        HeapErrorKind::DoubleFree { .. } => {
            format!("double free: {call}({:#x}), but this block was already freed", e.addr)
        }
        HeapErrorKind::Inside { block, .. } => {
            format!("invalid free: {call}({:#x}), {} bytes inside the block at {block:#x}", e.addr, e.addr - block)
        }
        HeapErrorKind::NotABlock => format!("invalid free: {call}({:#x}), but no block starts at this address", e.addr),
    }
}

/// A call stack in one line, innermost first: at most `n` functions, each
/// with its file and line where known.
pub fn stack_line(heap: &Heap, stack: StackId, n: usize) -> String {
    match heap.stack(stack) {
        None => "(no call stack)".to_string(),
        Some(st) if !st.is_named() => {
            st.frames.iter().take(n).map(|f| format!("{f:#x}")).collect::<Vec<_>>().join(" ← ")
        }
        Some(st) => st.lines().take(n).map(|l| line_text(l, false)).collect::<Vec<_>>().join(" ← "),
    }
}

/// Temporary allocations in percent of `allocs`, if there were any.
pub fn temporary_percent(lifetimes: &Lifetimes, allocs: u64) -> Option<u64> {
    (allocs > 0).then(|| (lifetimes.temporary * 100).div_ceil(allocs).min(100))
}

/// A duration in nanoseconds, short: `850ns`, `1.0µs`, `524µs`, `8.4s`,
/// `18min`.
pub fn short_ns(ns: u64) -> String {
    let f = ns as f64;
    let (value, unit) = match ns {
        0..1_000 => return format!("{ns}ns"),
        1_000..1_000_000 => (f / 1e3, "µs"),
        1_000_000..1_000_000_000 => (f / 1e6, "ms"),
        1_000_000_000..60_000_000_000 => (f / 1e9, "s"),
        _ => return format!("{:.0}min", f / 6e10),
    };
    if value < 10.0 { format!("{value:.1}{unit}") } else { format!("{value:.0}{unit}") }
}

/// The lifetimes a bucket of [`Lifetimes`] holds: `1.0µs–2.0µs`, `<1.0µs`
/// or `≥18min`.
pub fn lifetime_range(bucket: usize) -> String {
    match Lifetimes::range(bucket) {
        (0, Some(to)) => format!("<{}", short_ns(to)),
        (from, None) => format!("≥{}", short_ns(from)),
        (from, Some(to)) => format!("{}–{}", short_ns(from), short_ns(to)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiteSort {
    Live,
    Count,
    Churn,
    Temporary,
    Growth,
    GrowthRate,
}

impl SiteSort {
    pub fn next(self) -> SiteSort {
        match self {
            SiteSort::Live => SiteSort::Count,
            SiteSort::Count => SiteSort::Churn,
            SiteSort::Churn => SiteSort::Temporary,
            SiteSort::Temporary => SiteSort::Growth,
            SiteSort::Growth => SiteSort::GrowthRate,
            SiteSort::GrowthRate => SiteSort::Live,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SiteSort::Live => "live bytes",
            SiteSort::Count => "live blocks",
            SiteSort::Churn => "allocations",
            SiteSort::Temporary => "temporary allocations",
            SiteSort::Growth => "growth since the baseline",
            SiteSort::GrowthRate => "growth rate, sites that keep growing first",
        }
    }
}

pub fn site_rows(heap: &Heap, baseline: Option<&Baseline>, sort: SiteSort) -> Vec<SiteRow> {
    site_rows_with(heap, baseline, sort, None)
}

/// As [`site_rows`], with each site's trend from `trends`.
pub fn site_rows_with(
    heap: &Heap,
    baseline: Option<&Baseline>,
    sort: SiteSort,
    trends: Option<&Trends>,
) -> Vec<SiteRow> {
    let mut rows: HashMap<String, SiteRow> = HashMap::new();
    for (&stack, t) in heap.sites() {
        let name = site_name(heap, stack);
        let row = rows.entry(name.clone()).or_insert_with(|| SiteRow { name, ..Default::default() });
        row.live_bytes += t.live_bytes;
        row.live_count += t.live_count;
        row.allocs += t.allocs;
        row.frees += t.frees;
        row.allocated_bytes += t.allocated_bytes;
        row.stacks += 1;
        if let Some(l) = heap.lifetimes().get(&stack) {
            row.lifetimes.merge(l);
        }
    }
    if let Some(b) = baseline {
        let mut before: HashMap<String, u64> = HashMap::new();
        for (&stack, t) in b.heap.sites() {
            // Names from the current heap: stacks named after the baseline.
            *before.entry(site_name(heap, stack)).or_default() += t.live_bytes;
        }
        for (name, row) in rows.iter_mut() {
            row.growth = Some(row.live_bytes as i64 - before.get(name).copied().unwrap_or(0) as i64);
        }
    }
    // The program's own pools (annotation API), one row each.
    for (pool, t) in heap.pools() {
        let name = format!("pool: {pool}");
        rows.insert(
            name.clone(),
            SiteRow {
                name,
                live_bytes: t.live_bytes,
                live_count: t.live_count,
                allocs: t.allocs,
                frees: t.frees,
                allocated_bytes: t.allocated_bytes,
                growth: None,
                stacks: 0,
                lifetimes: Lifetimes::default(),
                trend: None,
            },
        );
    }
    // Blocks found by a heap walk are live without an allocation seen.
    let mut rows: Vec<SiteRow> = rows.into_values().filter(|r| r.allocs > 0 || r.live_count > 0).collect();
    if let Some(trends) = trends {
        for r in rows.iter_mut() {
            r.trend = trends.get(&r.name).copied();
        }
    }
    rows.sort_by(|a, b| {
        if sort == SiteSort::GrowthRate {
            // One without history enough for a trend may be growing: it comes
            // before those that are known not to.
            let key = |r: &SiteRow| match r.trend {
                Some(t) if t.only_grows => (3, t.rate),
                Some(t) if t.rate > 0.0 => (2, t.rate),
                None => (1, r.live_bytes as f64),
                Some(t) => (0, t.rate),
            };
            let (ka, kb) = (key(a), key(b));
            return kb.0.cmp(&ka.0).then(kb.1.total_cmp(&ka.1)).then_with(|| a.name.cmp(&b.name));
        }
        let key = |r: &SiteRow| match sort {
            SiteSort::Live | SiteSort::GrowthRate => r.live_bytes as i64,
            SiteSort::Count => r.live_count as i64,
            SiteSort::Churn => r.allocs as i64,
            SiteSort::Temporary => r.lifetimes.temporary as i64,
            SiteSort::Growth => r.growth.unwrap_or(0),
        };
        key(b).cmp(&key(a)).then_with(|| a.name.cmp(&b.name))
    });
    rows
}

/// The state of the heap at a moment, to compare with.
#[derive(Clone, Debug)]
pub struct Baseline {
    pub heap: Heap,
    pub ts_ns: u64,
}

/// One allocator arena, for the Stats tab.
#[derive(Clone, Debug)]
pub struct ArenaRow {
    pub id: ArenaId,
    pub start: u64,
    pub end: u64,
    pub used: ArenaUse,
    /// Whether glibc's malloc allocated the blocks, so that what it takes for
    /// them is known. Otherwise that counts as free.
    pub chunks: bool,
    /// Whether the arena existed before tracing: its live figures miss the
    /// blocks allocated before.
    pub partly_unknown: bool,
}

impl ArenaRow {
    fn new(id: ArenaId, chunks: bool) -> ArenaRow {
        ArenaRow { id, start: u64::MAX, end: 0, used: ArenaUse::default(), chunks, partly_unknown: false }
    }

    pub fn name(&self) -> String {
        self.id.label()
    }

    /// The row of blocks mapped on their own: fragmentation does not apply.
    pub fn standalone(&self) -> bool {
        self.id == ArenaId::OnTheirOwn
    }

    /// What malloc takes besides the bytes asked for, where that is known.
    pub fn overhead(&self) -> Option<u64> {
        self.chunks.then(|| self.used.overhead())
    }

    /// Free but still in RAM: resident pages beyond what live blocks need.
    pub fn bloat(&self) -> u64 {
        self.used.resident.saturating_sub(self.used.usable - self.used.free)
    }

    /// External fragmentation: the share of free memory not in the largest
    /// free extent (0% when all free memory is in one piece).
    pub fn fragmentation(&self) -> f64 {
        let ArenaUse { free, largest_free, .. } = self.used;
        if free == 0 || self.standalone() { 0.0 } else { 1.0 - largest_free.min(free) as f64 / free as f64 }
    }
}

/// Arenas of the allocator: the brk heap, each per-thread arena, and all
/// blocks mapped on their own, together, as [`Model::arenas`] tells them
/// apart (the map's arena colors use the same).
pub fn arena_rows(model: &Model) -> Vec<ArenaRow> {
    let heap = model.heap();
    let chunks = heap.in_glibc_chunks();
    let mut rows: Vec<ArenaRow> = Vec::new();
    let mut large = ArenaRow::new(ArenaId::OnTheirOwn, chunks);
    let arenas = model.arenas();
    for v in model.vmas() {
        let Some(id) = arenas.of(v) else { continue };
        let row = if id == ArenaId::OnTheirOwn {
            &mut large
        } else {
            match rows.iter().position(|r| r.id == id) {
                Some(i) => &mut rows[i],
                None => {
                    rows.push(ArenaRow::new(id, chunks));
                    rows.last_mut().expect("just pushed")
                }
            }
        };
        row.start = row.start.min(v.start);
        row.end = row.end.max(v.end);
        row.used.add(&model.arena_use(v, id, chunks));
        row.partly_unknown |= !heap.is_fresh(v.start, v.end);
    }
    if large.used.blocks > 0 {
        rows.push(large);
    }
    rows
}

/// Per call stack, the bytes and blocks of the blocks a leak scan found
/// unreachable that are still live in `heap`: the same block, born at the
/// same time, not one allocated at its address since.
pub fn leaked_by_stack(heap: &Heap, blocks: &[(u64, u64)]) -> HashMap<StackId, (u64, u64)> {
    let mut out: HashMap<StackId, (u64, u64)> = HashMap::new();
    for &(addr, born) in blocks {
        if let Some((at, al)) = heap.at(addr)
            && at == addr
            && al.born_ns == born
        {
            let t = out.entry(al.stack).or_default();
            t.0 += al.size;
            t.1 += 1;
        }
    }
    out
}

/// Per thread, the arena holding most of its live bytes and that share.
pub type ThreadArenas = HashMap<u32, (ArenaId, f64)>;

/// Per thread, the arena holding most of its live bytes, and the share of
/// them it holds. glibc gives each thread an arena, but a thread's cache
/// (tcache) also hands it chunks that other threads freed, from their
/// arenas: a thread that frees blocks of others allocates in their arenas
/// too. Blocks mapped on their own count as a place of their own.
pub fn thread_arenas(model: &Model) -> ThreadArenas {
    let mut bytes: HashMap<u32, HashMap<ArenaId, u64>> = HashMap::new();
    let arenas = model.arenas();
    for v in model.vmas() {
        let Some(id) = arenas.of(v) else { continue };
        for (_, al) in model.heap().overlapping(v.start, v.end) {
            *bytes.entry(al.tid).or_default().entry(id).or_default() += al.size;
        }
    }
    bytes
        .into_iter()
        .filter_map(|(tid, by_arena)| {
            let total: u64 = by_arena.values().sum();
            let (id, most) = by_arena.into_iter().max_by_key(|(id, b)| (*b, std::cmp::Reverse(*id)))?;
            (total > 0).then(|| (tid, (id, most as f64 / total as f64)))
        })
        .collect()
}

/// The largest cell whose blocks the inspector lists one by one; for a
/// larger cell it gives totals.
pub const BLOCK_LIST_MAX_CELL: u64 = 64 * 1024;

/// A block in a range of the map: a traced heap block, or a block of one
/// of the program's own pools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellBlock {
    pub addr: u64,
    pub size: u64,
    pub tid: u32,
    pub born_ns: u64,
    pub stack: StackId,
    /// The pool, for a block of one of the program's pools.
    pub pool: Option<std::sync::Arc<str>>,
}

/// The blocks in `[start, end)`: heap blocks, then pool blocks, each in
/// address order. The inspector lists them and `i` steps through them.
pub fn cell_blocks(heap: &Heap, start: u64, end: u64) -> Vec<CellBlock> {
    let mut out: Vec<CellBlock> = heap
        .overlapping(start, end)
        .map(|(addr, al)| CellBlock {
            addr,
            size: al.size,
            tid: al.tid,
            born_ns: al.born_ns,
            stack: al.stack,
            pool: None,
        })
        .collect();
    out.extend(heap.pool_blocks_in(start, end).map(|(addr, b)| CellBlock {
        addr,
        size: b.size,
        tid: b.tid,
        born_ns: b.born_ns,
        stack: b.stack,
        pool: Some(b.pool.clone()),
    }));
    out
}

/// The callers of the site in a call stack, innermost first: the functions
/// of the frames' sources after the site's (a site's call paths), those the
/// compiler inlined marked so, each at its line when sites are split by
/// line. A stack whose frames are not named yet has none. A stack cut at the frames kept ends in "…", so that its path stays
/// apart from one that ends there.
pub fn callers(heap: &Heap, stack: StackId) -> Vec<String> {
    let Some(st) = heap.stack(stack) else { return Vec::new() };
    let from = st.site_line.map_or(usize::MAX, |i| i + 1);
    let by_line = SiteRule::by_line();
    let caller = |l: SourceRef<'_>| match (by_line, l.inlined) {
        (true, _) => line_text(l, true),
        (false, true) => format!("{} (inlined)", short_name(l.function)),
        (false, false) => short_name(l.function).to_string(),
    };
    let mut callers: Vec<String> = st.lines().skip(from).map(caller).collect();
    if st.cut {
        callers.push("…".into());
    }
    callers
}

/// One call path of a site: the stacks whose site is the same and whose
/// callers, from the site outward, are the same functions. Stacks that
/// differ only inside the allocator, or in the line of a caller that
/// called from two places, are one path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathRow {
    /// The callers of the site, innermost first.
    pub callers: Vec<String>,
    pub live_bytes: u64,
    pub live_count: u64,
    pub allocs: u64,
    pub frees: u64,
    pub allocated_bytes: u64,
    /// Live bytes now minus at the baseline, if there is one.
    pub growth: Option<i64>,
    /// The call stacks of this path.
    pub stacks: Vec<StackId>,
    /// Its stacks went deeper than the frames kept: its outer callers are
    /// missing, and its callers end in "…".
    pub cut: bool,
    /// As [`SiteRow::lifetimes`].
    pub lifetimes: Lifetimes,
}

/// The call paths that reach `site`, by the same order as the site rows.
pub fn site_paths(heap: &Heap, baseline: Option<&Baseline>, site: &str, sort: SiteSort) -> Vec<PathRow> {
    let mut rows: HashMap<Vec<String>, PathRow> = HashMap::new();
    for (&stack, t) in heap.sites() {
        if site_name(heap, stack) != site {
            continue;
        }
        let callers = callers(heap, stack);
        let cut = heap.stack(stack).is_some_and(|st| st.cut);
        let row = rows.entry(callers.clone()).or_insert_with(|| PathRow { callers, cut, ..Default::default() });
        row.live_bytes += t.live_bytes;
        row.live_count += t.live_count;
        row.allocs += t.allocs;
        row.frees += t.frees;
        row.allocated_bytes += t.allocated_bytes;
        row.stacks.push(stack);
        if let Some(l) = heap.lifetimes().get(&stack) {
            row.lifetimes.merge(l);
        }
    }
    if let Some(b) = baseline {
        for row in rows.values_mut() {
            let before: u64 = row.stacks.iter().filter_map(|s| b.heap.sites().get(s)).map(|t| t.live_bytes).sum();
            row.growth = Some(row.live_bytes as i64 - before as i64);
        }
    }
    let mut rows: Vec<PathRow> = rows.into_values().filter(|r| r.allocs > 0 || r.live_count > 0).collect();
    for r in rows.iter_mut() {
        r.stacks.sort_unstable();
    }
    rows.sort_by(|a, b| {
        // Call paths have no series of their own: by live bytes then.
        let key = |r: &PathRow| match sort {
            SiteSort::Live | SiteSort::GrowthRate => r.live_bytes as i64,
            SiteSort::Count => r.live_count as i64,
            SiteSort::Churn => r.allocs as i64,
            SiteSort::Temporary => r.lifetimes.temporary as i64,
            SiteSort::Growth => r.growth.unwrap_or(0),
        };
        key(b).cmp(&key(a)).then_with(|| a.callers.cmp(&b.callers))
    });
    rows
}

/// A line of the Sites tab: a site, or one of the call paths of the site
/// that is open.
#[derive(Clone, Debug)]
pub enum SitesLine {
    Site(SiteRow),
    Path { site: String, path: PathRow, last: bool },
}

/// The lines of the Sites tab: every site, and under the open one, if it
/// is still there, its call paths.
pub fn sites_lines(heap: &Heap, baseline: Option<&Baseline>, sort: SiteSort, open: Option<&str>) -> Vec<SitesLine> {
    sites_lines_with(heap, baseline, sort, open, None)
}

/// As [`sites_lines`], with each site's trend from `trends`.
pub fn sites_lines_with(
    heap: &Heap,
    baseline: Option<&Baseline>,
    sort: SiteSort,
    open: Option<&str>,
    trends: Option<&Trends>,
) -> Vec<SitesLine> {
    let mut out = Vec::new();
    for row in site_rows_with(heap, baseline, sort, trends) {
        let opened = open == Some(row.name.as_str()) && row.stacks > 0;
        let name = row.name.clone();
        out.push(SitesLine::Site(row));
        if opened {
            let paths = site_paths(heap, baseline, &name, sort);
            let n = paths.len();
            out.extend(paths.into_iter().enumerate().map(|(i, path)| SitesLine::Path {
                site: name.clone(),
                path,
                last: i + 1 == n,
            }));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlv_core::pages::PAGE_SIZE;
    use mlv_core::{Body, Event, Source};

    fn traced(events: Vec<(u32, Body)>) -> Model {
        let mut m = Model::default();
        m.apply(Event { ts_ns: 1, tid: 1, src: Source::Agent, body: Body::HeapTraced { from_start: true } });
        for (i, (tid, body)) in events.into_iter().enumerate() {
            m.apply(Event { ts_ns: 2 + i as u64, tid, src: Source::Agent, body });
        }
        m
    }

    fn stack(id: StackId, names: &[&str]) -> [(u32, Body); 2] {
        let frames = (0..names.len() as u64).map(|i| 0x1000 * u64::from(id) + i).collect();
        [
            (1, Body::Stack { id, frames, cut: false }),
            (1, Body::StackNames { id, names: names.iter().map(|n| (*n).into()).collect() }),
        ]
    }

    /// A frame that is told by its place in a library does not name the library
    /// again as the file of its source.
    #[test]
    fn a_place_names_its_file_once() {
        let text = |function: &str| {
            let (function, file) = (function.into(), "/usr/lib/libc.so.6".into());
            line_text(SourceRef { frame: 0, function: &function, file: Some(&file), line: 0, inlined: false }, true)
        };
        assert_eq!(text("libc.so.6+0x9cf2"), "libc.so.6+0x9cf2");
        assert_eq!(text("strdup"), "strdup libc.so.6");
    }

    #[test]
    fn a_site_opens_into_its_call_paths_with_their_bytes() {
        let mut events = Vec::new();
        // Two stacks through the same callers that differ inside the
        // allocator are one path; a third reaches the site from elsewhere.
        events.extend(stack(1, &["operator new(unsigned long)", "make_buffer(int)", "worker(int)", "main"]));
        events.extend(stack(2, &["malloc", "make_buffer(int)", "worker(int)", "main"]));
        events.extend(stack(3, &["make_buffer(int)", "init()", "main"]));
        events.extend(stack(4, &["make_vector()", "main"]));
        for (i, (stack, size)) in [(1, 100), (2, 50), (3, 1000), (3, 24), (4, 7)].into_iter().enumerate() {
            events.push((1, Body::Alloc { addr: 0x10_000 + 0x1000 * i as u64, size, stack }));
        }
        events.push((1, Body::Free { addr: 0x11_000, size: None, stack: mlv_core::heap::NO_STACK }));
        let m = traced(events);
        let heap = m.heap();
        let paths = site_paths(heap, None, "make_buffer(int)", SiteSort::Live);
        let got: Vec<_> = paths.iter().map(|p| (p.callers.join(" < "), p.live_bytes, p.live_count, p.allocs)).collect();
        assert_eq!(got, [("init < main".to_string(), 1024, 2, 2), ("worker < main".to_string(), 100, 1, 2)]);
        assert_eq!(paths[1].stacks, [1, 2]);
        // The paths add up to their site.
        let site = site_rows(heap, None, SiteSort::Live).into_iter().find(|r| r.name == "make_buffer(int)").unwrap();
        assert_eq!(paths.iter().map(|p| p.live_bytes).sum::<u64>(), site.live_bytes);
        // Opened, the site is followed by its paths; the others stay closed.
        let lines = sites_lines(heap, None, SiteSort::Live, Some("make_buffer(int)"));
        let kinds: Vec<_> = lines
            .iter()
            .map(|l| match l {
                SitesLine::Site(r) => r.name.clone(),
                SitesLine::Path { path, last, .. } => format!("{} {last}", path.callers.join(" < ")),
            })
            .collect();
        assert_eq!(kinds, ["make_buffer(int)", "init < main false", "worker < main true", "make_vector()"]);
    }

    /// Tracing goes on in the next program where the agent is in that one too, and
    /// with eBPF. The poller may report an exec a second time, with a name that
    /// the program gave itself since.
    #[test]
    fn only_a_program_without_the_agent_is_not_traced() {
        let exec = |name: &str| Body::Exec { name: name.into() };
        let events = |list: Vec<(u64, Body)>| {
            let mut m = Model::default();
            list.into_iter().for_each(|(ts_ns, body)| m.apply(Event::new(ts_ns, Source::Agent, body)));
            untraced_program(&m).map(|(at, name)| (*at, name.to_string()))
        };
        let from_start = || Body::HeapTraced { from_start: true };
        let rings = || {
            let perms = mlv_core::Perms::parse("rw-s").unwrap();
            let name: Arc<str> = "/memfd:memlive-agent-rings (deleted)".into();
            let kind = mlv_core::vma::classify(perms, 1, Some(&name));
            Body::map(Vma {
                start: 0x1000,
                end: 0x2000,
                perms,
                offset: 0,
                dev: (0, 1),
                inode: 1,
                kind,
                name: Some(name),
            })
        };
        assert_eq!(events(vec![(1, exec("static"))]), None, "nothing was traced before");
        let gone = || Body::Unmap { start: 0x1000, len: 0x1000, stack: mlv_core::heap::NO_STACK };
        let first = || vec![(1, rings()), (2, from_start())];
        let then = |more: Vec<(u64, Body)>| events(first().into_iter().chain(more).collect());
        assert_eq!(then(vec![]), None);
        assert_eq!(then(vec![(5, exec("static")), (6, gone())]), Some((5, "static".into())));
        assert_eq!(then(vec![(5, exec("dynamic")), (6, gone()), (7, rings()), (8, from_start())]), None);
        assert_eq!(then(vec![(5, gone()), (6, rings()), (7, from_start()), (8, exec("dynamic"))]), None, "seen late");
        let ebpf = vec![(2, from_start()), (5, exec("server")), (5, from_start()), (9, exec("main-loop"))];
        assert_eq!(events(ebpf), None);
    }

    /// A path cut at the frames kept ends in "…": it stays apart from a path
    /// through the same functions that ended there.
    #[test]
    fn a_cut_call_path_ends_in_an_ellipsis() {
        let mut events = Vec::new();
        events.extend(stack(1, &["make_buffer(int)", "parse", "main"]));
        let [(tid, Body::Stack { id, frames, .. }), names] = stack(2, &["make_buffer(int)", "parse", "main"]) else {
            unreachable!()
        };
        events.extend([(tid, Body::Stack { id, frames, cut: true }), names]);
        events.push((3, Body::Alloc { addr: 0x1000, size: 64, stack: 1 }));
        events.push((3, Body::Alloc { addr: 0x2000, size: 32, stack: 2 }));
        let m = traced(events);
        assert_eq!(callers(m.heap(), 2), ["parse", "main", "…"]);
        let paths = site_paths(m.heap(), None, "make_buffer(int)", SiteSort::Live);
        let got: Vec<_> = paths.iter().map(|p| (p.callers.join(" < "), p.live_bytes, p.cut)).collect();
        assert_eq!(got, [("parse < main".to_string(), 64, false), ("parse < main < …".to_string(), 32, true)]);
    }

    /// Sorted by growth rate, a site without history enough for a trend stands
    /// above those known not to grow: it may be the one that does.
    #[test]
    fn a_young_site_stands_above_those_that_do_not_grow() {
        let mut events = Vec::new();
        for (id, name, size) in [(1, "cache", 4096), (2, "young", 64), (3, "leak", 32), (4, "younger", 32)] {
            events.extend(stack(id, &[name, "main"]));
            events.push((1, Body::Alloc { addr: 0x1000 * u64::from(id), size, stack: id }));
        }
        let m = traced(events);
        let trend = |only_grows, rate| Trend { only_grows, rate };
        let trends = Trends::from([("cache".into(), trend(false, 0.0)), ("leak".into(), trend(true, 3.0))]);
        let rows = site_rows_with(m.heap(), None, SiteSort::GrowthRate, Some(&trends));
        assert_eq!(rows.iter().map(|r| &*r.name).collect::<Vec<_>>(), ["leak", "young", "younger", "cache"]);
    }

    /// Counting a range from the heap's tallies finds what counting its
    /// blocks finds: the holder with the most bytes, its bytes and the bytes
    /// counted, in the site and thread modes, with and without a solo. The
    /// heap spans 6 MiB from the middle of a group, with blocks across pages,
    /// blocks of a group's length or more, and blocks a heap walk found.
    #[test]
    fn counts_from_the_heaps_tallies_are_those_of_the_blocks() {
        use mlv_core::walk::{Chunk, ChunkState, HeapWalk};
        const GROUP: u64 = 64 * PAGE_SIZE;
        const TWO_MIB: u64 = 8 * GROUP;
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        let mut events = Vec::new();
        for id in 1..=6 {
            events.extend(stack(id, &[&format!("Site{}::make()", id % 4), "main"]));
        }
        let base = 0x7f00_0000_0000u64;
        let mut addr = base + 5 * GROUP / 2;
        while addr < base + 3 * TWO_MIB {
            let size = match next(1024) {
                0 => GROUP + next(GROUP),
                1..=64 => 1 + next(3 * PAGE_SIZE),
                _ => next(400),
            };
            let (tid, stack) = (1 + next(3) as u32, 1 + next(6) as u32);
            events.push((tid, Body::Alloc { addr, size, stack }));
            addr += size.max(1).div_ceil(16) * 16 + 16 * next(16);
        }
        let chunks = vec![
            Chunk { addr: base + 3 * TWO_MIB, size: 4096, state: ChunkState::InUse },
            Chunk { addr: base + 3 * TWO_MIB + 8192, size: 640, state: ChunkState::TcacheStruct { tid: 2 } },
        ];
        let walk =
            HeapWalk { regions: vec![(base + 3 * TWO_MIB, base + 3 * TWO_MIB + 16384)], chunks, ..HeapWalk::default() };
        events.push((1, Body::HeapWalk(Arc::new(walk))));
        let m = traced(events);
        let heap = m.heap();
        let giants = heap.allocations().filter(|(_, al)| al.size >= GROUP).count();
        let walked = heap.allocations().filter(|(_, al)| untraced(al.stack)).count();
        assert!(
            heap.len() > 4000 && giants > 1 && walked == 2,
            "{} blocks, {giants} giants, {walked} walked",
            heap.len()
        );
        let solos = [None, Some(Solo::Site("Site1::make()".into())), Some(Solo::Thread(2)), Some(Solo::Thread(3))];
        for by in [CountBy::Site, CountBy::Thread] {
            for solo in &solos {
                let mut holders = Holders::new(heap, by, solo.as_ref());
                let tallied = holders.tallied();
                let mut check = |start: u64, end: u64| {
                    let (got, want) = (holders.count_from(start, end, tallied), holders.count_from(start, end, None));
                    assert_eq!(got, want, "{by:?}, solo {solo:?}, {start:#x}..{end:#x}");
                };
                for cell in [PAGE_SIZE, GROUP, 2 * GROUP, TWO_MIB, 2 * TWO_MIB] {
                    for start in (base..base + 4 * TWO_MIB).step_by(cell as usize) {
                        check(start, start + cell);
                    }
                }
                for _ in 0..200 {
                    let start = base + next(4 * TWO_MIB);
                    check(start, start + 1 + next(3 * TWO_MIB));
                }
            }
        }
    }

    /// Of sites holding equal bytes of a cell, the one whose first block
    /// comes first is drawn, whether the cell is counted from its blocks or
    /// from the tallies of the groups it covers.
    #[test]
    fn of_holders_with_equal_bytes_the_first_block_decides() {
        const CELL: u64 = 512 * PAGE_SIZE;
        let base = 0x7f00_0000_0000u64;
        let mut events = Vec::new();
        events.extend(stack(1, &["One::make()"]));
        events.extend(stack(2, &["Two::make()"]));
        // In the first cell of 2 MiB Two's block comes first, in the second
        // One's; each holds 100 bytes of each cell, in groups apart.
        events.push((1, Body::Alloc { addr: base + 0x100, size: 100, stack: 2 }));
        events.push((1, Body::Alloc { addr: base + 0x4_0100, size: 100, stack: 1 }));
        events.push((2, Body::Alloc { addr: base + CELL + 0x100, size: 100, stack: 1 }));
        events.push((2, Body::Alloc { addr: base + CELL + 0x4_0100, size: 60, stack: 2 }));
        events.push((2, Body::Alloc { addr: base + CELL + 0x4_1100, size: 40, stack: 2 }));
        let m = traced(events);
        let mut holders = Holders::new(m.heap(), CountBy::Site, None);
        let mut top = |start: u64| {
            let held = holders.count(start, start + CELL);
            held.top.map(|(h, bytes)| match h {
                Holder::Site(i) => (holders.name(i).to_string(), bytes, held.bytes),
                other => panic!("not a site: {other:?}"),
            })
        };
        assert_eq!(top(base), Some(("Two::make()".to_string(), 100, 200)));
        assert_eq!(top(base + CELL), Some(("One::make()".to_string(), 100, 200)));
        // By thread: one thread holds each cell.
        let mut holders = Holders::new(m.heap(), CountBy::Thread, None);
        assert_eq!(holders.count(base + CELL, base + 2 * CELL).top, Some((Holder::Thread(2), 200)));
    }

    #[test]
    fn the_blocks_of_a_cell_are_listed_heap_first_then_pools() {
        let mut events = vec![];
        events.extend(stack(1, &["make_buffer(int)", "main"]));
        events.push((3, Body::Alloc { addr: 0x2000, size: 64, stack: 1 }));
        events.push((3, Body::Alloc { addr: 0x1000, size: 32, stack: 1 }));
        events.push((4, Body::PoolAlloc { pool: "arena".into(), addr: 0x1800, size: 16, stack: 1 }));
        let m = traced(events);
        let got: Vec<_> =
            cell_blocks(m.heap(), 0x1000, 0x3000).iter().map(|b| (b.addr, b.tid, b.pool.is_some())).collect();
        assert_eq!(got, [(0x1000, 3, false), (0x2000, 3, false), (0x1800, 4, true)]);
        assert_eq!(callers(m.heap(), 1), ["main"]);
    }
}
