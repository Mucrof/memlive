//! The walk of every arena found, and the classification of each chunk it
//! read, from the arenas' bins and the threads' caches.

use std::collections::{HashMap, HashSet};

use mlv_core::units::format_size;
use mlv_core::vma::Vma;
use mlv_core::walk::{BinTally, Chunk, DOES_NOT_FIT, HeapWalk, WalkedArena, WalkedCache};

use crate::heapwalk::arenas::{
    Arenas, CacheList, anonymous_areas, brk_heap, is_main, read_cache, struct_sized, tcache_bin, tls_offsets, tls_words,
};
use crate::heapwalk::chunks::{
    ChunkSet, Chunks, End, FAST, FINGERPRINT_AT, Raw, SURE, Seg, chunk_end, fingerprint, next_part, segment_below,
    walk_chunks, walk_segment,
};
use crate::heapwalk::layout::GLIBC_2_30;
use crate::heapwalk::mapped::{MAPPED_RESYNC_PAGES, MAPPED_SCAN_PAGES, mapped_block, search_every_page};
use crate::heapwalk::memory::{Window, read_bytes, word};
use crate::heapwalk::trim::{DEFAULT_TRIM_THRESHOLD, Trim};
use crate::heapwalk::{CHUNK_HDR, Glibc, HEAP_MAX, Layout, MINSIZE, PAGE, SIZE_BITS, Unfinished, WINDOW, without};
use crate::stop::StoppedThread;

/// How many words of threads' storage that point outside the memory a
/// walk read it follows at most, reading the size field there, to tell
/// whether they can name a cache structure (see [`walk_arenas`]).
const TLS_POINTER_READS: u32 = 1024;

/// A heap of an arena to walk: the walk finds them all in the arenas'
/// records first, and walks them in address order after (see
/// [`walk_arenas`]).
struct Planned {
    /// Whose arena it is (an index into the walk's arenas), and its place
    /// among the heaps found, which its arena's list of heaps keeps.
    arena: usize,
    order: usize,
    /// Where its first chunk is, or, for the brk heap of a static program
    /// whose `mp_` was not found, where to look for it: the first place in
    /// `[from, search_end)`, 16 bytes apart, from which the chunks reach
    /// the top chunk.
    start: Option<u64>,
    from: u64,
    search_end: u64,
    /// Where its chunks end, and the arena's top chunk when it holds it
    /// (the walk must end there).
    end: u64,
    top: Option<u64>,
    /// The main arena's brk heap, or the heap of a thread arena at `heap`
    /// whose chunks end at `end`.
    main: bool,
    heap: u64,
}

/// A main arena whose memory is not contiguous, whose segments are looked
/// for among the anonymous areas.
struct Scattered {
    /// Its index in the walk's arenas.
    arena: usize,
    /// Where its first segment starts (`sbrk_base`, aligned), when known.
    first: Option<u64>,
    top: u64,
    /// Chunks its bins link to first and last: each lies in a segment.
    binned: Vec<u64>,
}

/// Walks the chunks of every arena found, then the blocks mapped on their
/// own, and classifies the chunks read: all that reads the program's
/// memory, while its threads stand still. Making the chunks read into the
/// walk's result is left to [`Unfinished::finish`], once they go on.
#[allow(clippy::too_many_arguments)]
pub(super) fn walk_arenas(
    w: &mut Window,
    maps: &[Vma],
    data: &[(u64, u64)],
    threads: &[StoppedThread],
    mut l: Layout,
    arenas: Arenas,
    glibc: &Glibc,
) -> Unfinished {
    let mut out = HeapWalk::default();
    let Arenas { heaps, states, par, left_out } = arenas;
    let heap_vma = brk_heap(maps);
    let sbrk_base = par.map(|p| p.sbrk_base).filter(|&b| b != 0);
    // The heaps to walk, as the arenas' records give them: walked once all
    // are found, in address order, so that the chunks read are in address
    // order too (see `Unfinished`).
    let mut plan: Vec<Planned> = Vec::new();
    let mut scattered: Option<Scattered> = None;
    for s in &states {
        let main = is_main(s.addr, &heaps, data);
        let mut arena = WalkedArena::new(s.addr, main);
        arena.system_mem = s.system_mem;
        arena.max_system_mem = s.max_system_mem;
        arena.contiguous = s.contiguous();
        if !s.unused() && s.mutex == 0 {
            arena.top = s.top;
            arena.top_size = s.top.checked_add(8).and_then(|h| w.u64(h)).map_or(0, |f| f & !SIZE_BITS);
        }
        if s.mutex != 0 {
            out.skipped.push(format!("the arena at {:#x}: {left_out}", s.addr));
            out.arenas.push(arena);
            continue;
        }
        if main && s.unused() {
            out.arenas.push(arena);
            continue;
        }
        if main && !s.contiguous() {
            // Its segments are found with the blocks mapped on their own,
            // below.
            let binned = s
                .bins
                .iter()
                .enumerate()
                .filter(|&(i, &(fd, _))| fd != s.bin_self(i))
                .flat_map(|(_, &(fd, bk))| [fd, bk]);
            scattered = Some(Scattered {
                arena: out.arenas.len(),
                first: sbrk_base.and_then(|b| b.checked_next_multiple_of(16)),
                top: s.top,
                binned: binned.collect(),
            });
        } else if main {
            match heap_vma.clone().filter(|v| v.contains(&s.top)) {
                Some(v) => {
                    // Where the top chunk ends, as its size field says, when
                    // that is inside [heap] and no more than the memory the
                    // arena has from the system (glibc checks the same
                    // before it takes from the top: "corrupted top size").
                    // Otherwise the field was written over, typically by a
                    // block that ran past its end into the top's header:
                    // the end of [heap] is taken instead, and the walk then
                    // fails at the top chunk, which must end there, rather
                    // than take memory far past the heap for a free chunk.
                    let top_end = s
                        .top
                        .checked_add(arena.top_size)
                        .filter(|&e| e <= v.end && arena.top_size <= s.system_mem)
                        .unwrap_or(v.end);
                    // The first chunk: where `sbrk_base` says, after the
                    // thread-local storage a static program keeps at the
                    // start of its brk heap; without `mp_`, at the heap's
                    // start, or, in a static program, where a walk from it
                    // reaches the top chunk (each walk counted against the
                    // walk's budget).
                    let start = match sbrk_base.filter(|b| v.contains(b)) {
                        Some(b) => Some(b.next_multiple_of(16)),
                        None if !glibc.is_static() => Some(v.start),
                        None => None,
                    };
                    plan.push(Planned {
                        arena: out.arenas.len(),
                        order: plan.len(),
                        start,
                        from: start.unwrap_or(v.start),
                        search_end: v.start.saturating_add(64 << 10).min(s.top),
                        end: top_end,
                        top: Some(s.top),
                        main: true,
                        heap: v.end,
                    });
                }
                None => out.skipped.push(format!("the main arena: its top chunk {:#x} is outside [heap]", s.top)),
            }
        } else {
            // From the heap holding the top chunk back to the arena's first,
            // each heap once: damaged links could make a loop.
            let mut h = s.top & !(HEAP_MAX - 1);
            let mut top = Some(s.top);
            let mut seen: HashSet<u64> = HashSet::new();
            let planned = plan.len();
            while let Some(&(ar_ptr, prev, size)) = heaps.get(&h).filter(|&&(a, _, _)| a == s.addr) {
                if !seen.insert(h) {
                    out.skipped.push(format!(
                        "the arena at {:#x}: it is damaged at {h:#x}, where its heaps link back to one walked already",
                        s.addr
                    ));
                    break;
                }
                // The first heap of an arena holds its state after the
                // heap's record; the first chunk's block is 16-aligned.
                let start = if ar_ptr == h + l.heap_info {
                    (h + l.heap_info + l.state_size + CHUNK_HDR).next_multiple_of(16) - CHUNK_HDR
                } else {
                    h + l.heap_info
                };
                plan.push(Planned {
                    arena: out.arenas.len(),
                    order: plan.len(),
                    start: Some(start),
                    from: start,
                    search_end: start,
                    end: h + size,
                    top,
                    main: false,
                    heap: h,
                });
                if prev == 0 || prev == h {
                    break;
                }
                (h, top) = (prev, None);
            }
            if plan.len() == planned {
                out.skipped
                    .push(format!("the arena at {:#x}: memlive did not find the heap with its top chunk", s.addr));
            }
        }
        out.arenas.push(arena);
    }
    // The heaps, in address order, their chunks one after the other in
    // `raws`. Room for as many as their memory can hold is asked for at
    // once, and taken only as the chunks come: growing the list would copy
    // it where the allocator keeps it in its heap rather than in a mapping
    // of its own.
    plan.sort_by_key(|p| p.from);
    let room = plan.iter().fold(0u64, |n, p| n.saturating_add(p.end.saturating_sub(p.from) / MINSIZE + 2));
    let mut raws: Vec<Raw> = Vec::new();
    let _ = raws.try_reserve(usize::try_from(room).unwrap_or(usize::MAX));
    // Which chunks of `raws` each heap or segment holds.
    let mut segs: Vec<Seg> = Vec::new();
    let mut walked_heaps: Vec<(usize, usize, (u64, u64))> = Vec::new();
    // The arenas a heap of which is damaged, and what the walk leaves out there.
    let mut damaged: HashSet<usize> = HashSet::new();
    let mut left_out: Vec<(u64, u64)> = Vec::new();
    for p in &plan {
        let name = match p.main {
            true => "the main arena".to_string(),
            false => format!("the heap at {:#x}", p.heap),
        };
        let mut first = raws.len();
        let mut part = match p.start {
            Some(start) => walk_chunks(w, &mut raws, start, p.end, p.top).map(|ended| (start, ended)),
            None => {
                let mut found = None;
                for at in (p.from..p.search_end).step_by(16) {
                    match walk_chunks(w, &mut raws, at, p.end, p.top) {
                        Ok(End::Damage(..)) if raws.len() - first < SURE => raws.truncate(first),
                        Ok(ended) => {
                            found = Some((at, ended));
                            break;
                        }
                        Err(_) => break,
                    }
                }
                found.ok_or_else(|| match w.spent() {
                    true => format!("{}, and memlive had not found its first chunk yet", w.budget.left_out()),
                    false => "memlive did not find its first chunk".into(),
                })
            }
        };
        // The main arena's brk heap has a part more for each time the program
        // moved the break itself.
        let mut what = name.clone();
        loop {
            let (start, ended) = match part {
                Ok(part) => part,
                Err(why) => {
                    out.skipped.push(format!("{what}: {why}"));
                    break;
                }
            };
            let end = match &ended {
                End::Heap => None,
                End::Break(at) => Some(*at),
                End::Damage(at, why) => {
                    damaged.insert(p.arena);
                    left_out.push((*at, if p.main { p.heap } else { p.end }));
                    let Some(last) = raws[first..].last() else {
                        out.skipped.push(format!("{name}: it is damaged at {at:#x} ({why})"));
                        break;
                    };
                    // The commonest damage: the program wrote past the end of
                    // this block.
                    let (block, usable) = (last.addr + CHUNK_HDR, format_size(last.size() - CHUNK_HDR / 2));
                    out.skipped.push(format!(
                        "{name} from {at:#x} on: it is damaged there ({why}), right after the {}block at {block:#x} \
                         ({usable})",
                        if last.in_use() { "" } else { "free " }
                    ));
                    Some(*at)
                }
            };
            let (region, heap) = match (p.main, end) {
                (true, end) => {
                    let part = (start, end.unwrap_or(p.heap));
                    (part, part)
                }
                (false, None) => ((p.heap, p.heap + HEAP_MAX), (p.heap, p.end)),
                (false, Some(end)) => ((p.heap, end), (p.heap, end)),
            };
            segs.push(Seg { arena: p.arena, chunks: first..raws.len(), region, heap, name: what });
            out.regions.push(region);
            walked_heaps.push((p.order, p.arena, heap));
            let (End::Break(from), Some(top)) = (ended, p.top) else { break };
            what = format!("{name} from {from:#x} on");
            first = raws.len();
            part = next_part(w, &mut raws, from, p.end, top).and_then(|found| {
                found.ok_or_else(|| {
                    "the program moved the break itself (`sbrk`), and memlive did not find where malloc went on".into()
                })
            });
        }
    }
    // Each arena lists its heaps as they were found: a thread arena's from
    // the one holding its top chunk back.
    walked_heaps.sort_by_key(|h| h.0);
    for (_, arena, heap) in walked_heaps {
        out.arenas[arena].heaps.push(heap);
    }
    let mut mapped: Vec<Chunk> = Vec::new();
    // Anonymous areas outside the arenas walked so far: blocks too large
    // for an arena, each in a mapping of its own, which the kernel merges
    // with its neighbours into one area when they touch, and the segments
    // of a main arena whose memory is not contiguous. Each area is walked
    // block after block from its start; where nothing follows, the next is
    // looked for at the following pages, for a while.
    // What is left of the anonymous mappings once the heaps walked so far
    // are taken out: the kernel merges a thread arena's heap with an
    // anonymous mapping that touches it, a part of the main arena or a
    // block mapped on its own. Mappings that touch count as one: the kernel
    // splits that of a block where the program asks for huge pages for a part of
    // it, or locks one in RAM.
    let mut areas: Vec<(u64, u64)> = Vec::new();
    let brk = |v: &Vma| v.name.as_deref() == Some("[heap]");
    for v in
        maps.iter().filter(|v| v.perms.write && !v.perms.shared && (v.is_anonymous() || scattered.is_some() && brk(v)))
    {
        match areas.last_mut() {
            Some(last) if last.1 == v.start => last.1 = v.end,
            _ => areas.push((v.start, v.end)),
        }
    }
    let mut walked = out.regions.clone();
    walked.sort_unstable();
    let areas = without(&areas, &walked);
    let mut segments: Vec<(u64, u64, Vec<Raw>)> = Vec::new();
    if let Some(sc) = &scattered
        && let Some(f) = sc.first
        && let Some(&(_, end)) = areas.iter().find(|&&(s, e)| (s..e).contains(&f))
        && let Ok((chunks, seg_end)) = walk_segment(w, f, end, sc.top)
    {
        segments.push((f, seg_end, chunks));
    }
    let mut pages_left = MAPPED_SCAN_PAGES;
    for &(start, end) in &areas {
        let (mut pos, mut search) = (start, MAPPED_RESYNC_PAGES);
        // Each block found, or page looked at, counts as a step: a program can
        // hold many blocks mapped on their own.
        while pos < end && search > 0 && pages_left > 0 && w.step(pos).is_ok() {
            if let Some(&(_, seg_end, _)) = segments.iter().find(|(s, e, _)| (*s..*e).contains(&pos)) {
                (pos, search) = (seg_end, MAPPED_RESYNC_PAGES);
                continue;
            }
            if let Some(block) = mapped_block(w, pos, end) {
                mapped.push(block.chunk);
                out.regions.push(block.region);
                (pos, search) = (block.region.1, MAPPED_RESYNC_PAGES);
                continue;
            }
            if let Some(sc) = &scattered
                && let Ok((chunks, seg_end)) = walk_segment(w, pos, end, sc.top)
            {
                segments.push((pos, seg_end, chunks));
                (pos, search) = (seg_end, MAPPED_RESYNC_PAGES);
                continue;
            }
            pos = (pos & !(PAGE - 1)) + PAGE;
            search -= 1;
            pages_left -= 1;
        }
    }

    if let Some(sc) = &scattered {
        // The segments holding the top chunk and the chunks of the bins,
        // when the scan above did not reach them: each is looked for from
        // below that chunk, down to where its area starts.
        for seed in std::iter::once(sc.top).chain(sc.binned.iter().copied()) {
            if segments.iter().any(|(s, e, _)| (*s..*e).contains(&seed)) {
                continue;
            }
            let Some(&(start, end)) = areas.iter().find(|&&(s, e)| (s..e).contains(&seed)) else { continue };
            if let Some(found) = segment_below(w, start, end, seed, sc.top) {
                segments.retain(|(s, e, _)| *e <= found.0 || *s >= found.1);
                segments.push(found);
            }
        }
        segments.sort_unstable_by_key(|s| s.0);
        let arena = &mut out.arenas[sc.arena];
        for (start, end, chunks) in segments {
            segs.push(Seg {
                arena: sc.arena,
                chunks: raws.len()..raws.len() + chunks.len(),
                region: (start, end),
                heap: (start, end),
                name: format!("the main arena's part at {start:#x}"),
            });
            raws.extend(chunks);
            out.regions.push((start, end));
            arena.heaps.push((start, end));
        }
        if !arena.heaps.iter().any(|&(s, e)| (s..e).contains(&sc.top)) {
            out.skipped.push(format!(
                "the main arena: its memory is in several parts (brk could not grow), and memlive did not find the one \
                 with its top chunk {:#x}",
                sc.top
            ));
        }
        let lost = sc.binned.iter().filter(|&&c| !arena.heaps.iter().any(|&(s, e)| (s..e).contains(&c))).count();
        if lost > 0 {
            out.skipped.push(format!(
                "the main arena: its memory is in several parts, and {lost} of its free chunks are in parts that memlive \
                 did not find"
            ));
        }
    }
    // malloc's own count of the blocks it mapped says whether there are more.
    let counted = par.map(|p| p.mapped as usize);
    if let Some(more) = counted.and_then(|n| n.checked_sub(mapped.len())).filter(|&n| n > 0) {
        let mut taken = out.regions.clone();
        taken.sort_unstable();
        for block in search_every_page(w, &without(&areas, &taken), more) {
            mapped.push(block.chunk);
            out.regions.push(block.region);
        }
        mapped.sort_unstable_by_key(|c| c.addr);
    }
    if let Some((at, _)) = w.budget.spent_at {
        let parts = match (&scattered, counted) {
            (Some(_), Some(_)) => Some("parts of the main arena"),
            (Some(_), None) => Some("separately mapped blocks and parts of the main arena"),
            (None, None) => Some("separately mapped blocks"),
            (None, Some(_)) => None,
        };
        if let Some(parts) = parts {
            out.skipped.push(format!("the remaining {parts}, from {at:#x} on: {}", w.budget.left_out()));
        }
    }
    if let Some(n) = counted.filter(|&n| n > mapped.len()) {
        let why = match w.spent() {
            true => w.budget.left_out(),
            false => "memlive did not find them".into(),
        };
        out.skipped.push(format!("{} of {n} separately mapped blocks: {why}", n - mapped.len()));
    }
    // The chunks read are classified next, within the same budget. None can be
    // told from a cached one before the caches and the fast bins are known,
    // which takes every chunk: past the deadline before then, none is
    // classified. Past it later, the heaps not classified yet are left out,
    // each named. The clock is read at once: the steps may have taken all their
    // share.
    w.budget.until_clock = 0;
    let mut by_region: Vec<&Seg> = segs.iter().collect();
    by_region.sort_unstable_by_key(|s| s.region.0);
    let by_addr = Chunks::new(&raws, &by_region, &mut || w.budget.late()).unwrap_or(Chunks {
        raws: &raws,
        runs: Vec::new(),
        bits: Vec::new(),
        before: Vec::new(),
        spans: Vec::new(),
    });
    // Threads' cache structures, and the key that marks cached chunks: each
    // thread's structure where its storage says it is, read wherever it
    // lies, in a heap walked or not (a heap left out can hold the cache of
    // a thread whose cached chunks lie in heaps walked). The C library
    // keeps it in a thread-local variable (`tcache`), at the same distance
    // from the thread pointer in every thread, which a few threads tell
    // (see `tls_offsets`), then a read of each thread's. A block shaped
    // like a structure that no thread names is not taken: a program can
    // make any number of them, their lists running anywhere. Which arena each
    // thread uses comes the same way (`thread_arena`).
    let mem = w.mem;
    let anon = anonymous_areas(maps);
    let in_anon = |v: u64| anon.get(anon.partition_point(|&(_, e)| e <= v)).is_some_and(|&(s, _)| s <= v);
    let walked =
        |v: u64| by_region.get(by_region.partition_point(|g| g.region.1 <= v)).is_some_and(|g| g.region.0 <= v);
    // The chunks that could hold one (by the layout as found: the sizes do
    // not change with what the caches tell below).
    let shape = l;
    let candidate = move |r: &Raw| r.in_use() && struct_sized(r.size(), &shape);
    // Whether a word in a thread's storage can name a structure: a block in
    // anonymous memory, at a chunk of a structure's size that looks in use
    // where the walk read it, or whose size field says so elsewhere.
    let pointer_reads = std::cell::Cell::new(0u32);
    let names_struct = |v: u64| {
        v.is_multiple_of(16)
            && in_anon(v)
            && match by_addr.get(v.wrapping_sub(CHUNK_HDR)) {
                Some(r) => candidate(r),
                None if walked(v) => false,
                None => {
                    pointer_reads.set(pointer_reads.get() + 1);
                    pointer_reads.get() <= TLS_POINTER_READS
                        && read_bytes(mem, v - 8, 8).is_some_and(|b| struct_sized(word(&b, 0) & !SIZE_BITS, &shape))
                }
            }
    };
    let arena_of: HashMap<u64, usize> = out.arenas.iter().enumerate().map(|(i, a)| (a.state, i)).collect();
    let ([struct_at, state_at], looked, unreadable) =
        tls_offsets(w, maps, threads, [&names_struct, &|v| arena_of.contains_key(&v)]);
    let mut structs: HashMap<u64, Vec<CacheList>> = HashMap::new();
    let mut owner: HashMap<u64, u32> = HashMap::new();
    let mut keys: HashMap<u64, u32> = HashMap::new();
    let mut key_reads = 0;
    // How many threads have a cache the walk could not read, and why, the
    // first's.
    let (mut unread, mut why): (usize, Option<String>) = (0, None);
    let words = tls_words(w, threads, [struct_at, state_at]);
    for (n, &(tid, [block, state])) in words.iter().enumerate() {
        // A structure is read whole, a system call: the clock is read for
        // each.
        if struct_at.is_some() && w.budget.late_now() {
            unread += words.len() - n;
            why.get_or_insert("there was no time left for this".into());
            break;
        }
        if let Some(&i) = state.and_then(|s| arena_of.get(&s)) {
            out.arenas[i].threads.push(tid);
        }
        if struct_at.is_none() {
            continue;
        }
        let failed = match block {
            None => "memlive could not read the thread's storage".to_string(),
            // No cache yet, or the C library's own, outside the heap.
            Some(b) if b == 0 || !in_anon(b) => continue,
            Some(b) => match read_cache(w, b, &by_addr, &walked, &l, &mut key_reads) {
                Ok(Some((heads, k))) => {
                    for (key, n) in k {
                        *keys.entry(key).or_default() += n;
                    }
                    structs.insert(b, heads);
                    owner.insert(b, tid);
                    continue;
                }
                Ok(None) => continue,
                Err(e) => {
                    // A chunk of a structure's size the thread names is its
                    // structure, though its lists do not hold together.
                    if by_addr.get(b - CHUNK_HDR).is_some_and(candidate) {
                        owner.insert(b, tid);
                    }
                    e
                }
            },
        };
        unread += 1;
        why.get_or_insert(format!("{failed} (thread {tid})"));
    }
    if struct_at.is_some() && words.len() < threads.len() {
        // The threads the deadline left out (then no heap is classified).
        unread += threads.len() - words.len();
        why.get_or_insert("there was no time left for this".into());
    } else if struct_at.is_none() && looked - unreadable < threads.len() {
        // No thread looked at has a cache; those not looked at, or whose
        // storage could not be read, may.
        unread += threads.len() - (looked - unreadable);
        why.get_or_insert(match unreadable == looked {
            true => "memlive could not read the storage of the threads".into(),
            false => {
                format!("memlive found no cache for the first {looked} threads, but the others may have one")
            }
        });
    }
    for a in &mut out.arenas {
        a.threads.sort_unstable();
    }
    let key = keys.into_iter().max_by_key(|&(_, n)| n).map(|(k, _)| k);
    if glibc.is_guessed() && l.versions == GLIBC_2_30.versions {
        // glibc 2.30 to 2.34 do not all mask their links or use a random
        // key, and a program whose glibc is not known does not say which it
        // is: its caches do.
        l.key_is_struct = key.is_some_and(|k| structs.contains_key(&k));
        if let Some(masked) = masked_links(&structs, &by_addr) {
            l.safe_linking = masked;
        }
    }
    let mut lists = Lists {
        chunks: &by_addr,
        safe_linking: l.safe_linking,
        mapped: &mapped,
        left_out: &left_out,
        reads: LISTED_READS,
    };
    // Which cache each cached chunk is in: follow the masked chains, whose
    // links lead from block to block.
    let mut cached_by: HashMap<u64, u32> = HashMap::new();
    // The chunks in a cache, first those that its lists tell: where a list is as
    // long as the cache says, and each chunk of the list's size, glibc takes
    // them all for free, whatever the program wrote over the key in them.
    let mut cached = ChunkSet::new(raws.len());
    for (block, heads) in &structs {
        let tid = owner.get(block).copied().unwrap_or(0);
        for list in heads {
            let (mut e, mut sound, mut along) = (list.first, true, Vec::new());
            while let Some(c) = lists.chunk(w, e.wrapping_sub(CHUNK_HDR), true) {
                // A chunk met before: only a damaged heap has a loop.
                if w.budget.late() || cached_by.insert(c.addr, tid).is_some() {
                    break;
                }
                e = lists.unmasked(&c);
                sound &= c.size.is_some_and(|size| tcache_bin(size, l.tcache_bins) == Some(list.bin));
                along.push(c);
            }
            if sound && e == 0 && list.holds(&l, par.as_ref()) == Some(along.len() as u64) {
                for i in along.iter().filter_map(|c| c.read) {
                    cached.insert(i);
                }
            }
        }
    }
    // The fast bins' chunks (glibc before 2.43) look in use too: each list
    // starts in the arena's state and goes on through the chunks' first
    // words, masked like the cache's.
    let mut fast = Met::new(raws.len());
    for s in &states {
        for &head in &s.fastbins {
            let mut p = head;
            while let Some(c) = lists.chunk(w, p, true) {
                if w.budget.late() || !fast.insert(&c) {
                    break;
                }
                p = lists.unmasked(&c);
            }
        }
    }
    let fast = fast.read;
    // The key that marks a cached chunk: one random value, or (glibc 2.29
    // to 2.33) the address of its thread's cache structure. A chunk keeps
    // only a fingerprint of the word that would hold it (see `Raw`): where
    // that is the key's, the word is read again.
    let is_key = |k: u64| if l.key_is_struct { structs.contains_key(&k) } else { key == Some(k) };
    let mut prints = vec![0u64; 1 << (64 - FINGERPRINT_AT - 6)];
    let keys: Vec<u64> = match l.key_is_struct {
        true => structs.keys().copied().collect(),
        false => key.into_iter().collect(),
    };
    for k in keys {
        prints[(fingerprint(k) / 64) as usize] |= 1 << (fingerprint(k) % 64);
    }
    // A cache the walk could not read can hold chunks that look in use. The
    // key tells them, though not whose they are, where one key marks every
    // cache's (glibc 2.34 on) and another cache gave it; otherwise each
    // chunk such a cache could hold is left unknown, and the walk says so.
    let unsure = unread > 0 && (l.key_is_struct || key.is_none());
    let could_be_cached = |i: usize, r: &Raw| {
        tcache_bin(r.size(), l.tcache_bins).is_some()
            && !fast.contains(i)
            && !(struct_sized(r.size(), &l) && owner.contains_key(&(r.addr + CHUNK_HDR)))
    };
    let mut unknown = ChunkSet::new(raws.len());
    // How many of the heaps classified hold, for a cache not read, and for
    // a word that could not be read again.
    let (mut unknown_kept, mut unread_kept) = (0, 0);
    // Heap by heap, in the order read, so that the heaps classified in time
    // are the first chunks read, kept, and the others left out.
    let mut classified = 0;
    // A word near the last one read again comes through the window, which
    // then holds those after it; one far from it is read alone, 8 bytes
    // instead of a window's 64 KiB.
    let mut near = 0u64;
    if !w.budget.late {
        'segs: for s in &segs {
            let (mut here, mut unread_here) = (0, 0);
            for i in s.chunks.clone() {
                if w.budget.late() {
                    break 'segs;
                }
                let r = &raws[i];
                if r.top() || !r.in_use() || cached.contains(i) {
                    continue;
                }
                let print = r.fingerprint();
                // `None` where the fingerprint is no key's; `Some(None)`
                // where the word could not be read again.
                let word = (prints[(print / 64) as usize] >> (print % 64) & 1 != 0).then(|| {
                    let at = r.addr + CHUNK_HDR + 8;
                    let close = at.wrapping_sub(near) < WINDOW;
                    near = at;
                    if close { w.u64(at) } else { w.word(at) }
                });
                match word {
                    Some(Some(k)) if is_key(k) => {
                        cached.insert(i);
                    }
                    Some(None) if could_be_cached(i, r) => {
                        unknown.insert(i);
                        unread_here += 1;
                    }
                    _ if unsure && could_be_cached(i, r) => {
                        unknown.insert(i);
                        here += 1;
                    }
                    _ => {}
                }
            }
            unknown_kept += here;
            unread_kept += unread_here;
            classified += 1;
        }
    }
    if unread > 0 && classified > 0 {
        let why = why.unwrap_or_default();
        let (whose, them) = match unread {
            1 => ("a thread's cache".to_string(), "it"),
            n => (format!("the caches of {n} threads"), "them"),
        };
        out.skipped.push(match (unsure, unknown_kept) {
            (true, 1) => format!("{whose}: {why}. One chunk could be in {them}, so memlive left it out too"),
            (true, n) => format!("{whose}: {why}. {n} chunks could be in {them}, so memlive left them out too"),
            (false, _) => {
                format!("{whose}: {why}. memlive knows which chunks are in {them}, but not which thread they belong to")
            }
        });
    }
    match unread_kept {
        0 => {}
        1 => out.skipped.push("a chunk: memlive could not read whether it is in a thread's cache".into()),
        n => out.skipped.push(format!("{n} chunks: memlive could not read whether they are in a thread's cache")),
    }
    for s in &segs[classified..] {
        out.regions.retain(|&r| r != s.region);
        out.arenas[s.arena].heaps.retain(|&h| h != s.heap);
        out.skipped.push(format!("{}: {DOES_NOT_FIT} {}", s.name, w.budget.time()));
    }
    // What glibc's records hold: each arena's bins along their lists, its fast
    // bins, each thread's cache. A chunk is in one list at most: one met a
    // second time means damaged lists (a loop, or two lists that join), and the
    // list is cut there, so that all of them together take a step a chunk at
    // most.
    let mut listed = Met::new(raws.len());
    let mut joined: Option<u64> = None;
    let mut once = |c: &Listed| {
        let first = listed.insert(c);
        if !first {
            joined.get_or_insert(c.addr);
        }
        first
    };
    for (s, arena) in states.iter().zip(out.arenas.iter_mut()).filter(|(s, _)| s.mutex == 0) {
        for (i, &(fd, _)) in s.bins.iter().enumerate() {
            let mut tally = BinTally::new(i as u16 + 1);
            let mut p = fd;
            while p != s.bin_self(i) && !w.budget.late() {
                // A list that leads into a part not walked is cut there, unless
                // that is the rest of a damaged heap.
                let Some(c) = lists.chunk(w, p, false).filter(&mut once) else { break };
                c.count_in(&mut tally);
                p = c.link;
            }
            if tally.count > 0 {
                arena.bins.push(tally);
            }
        }
        for (j, &head) in s.fastbins.iter().enumerate() {
            let mut tally = BinTally::new(j as u16);
            let mut p = head;
            while !w.budget.late()
                && let Some(c) = lists.chunk(w, p, true).filter(&mut once)
            {
                c.count_in(&mut tally);
                p = lists.unmasked(&c);
            }
            if tally.count > 0 {
                arena.fast.push(tally);
            }
        }
    }
    for (&block, heads) in &structs {
        if w.budget.late() {
            break;
        }
        if heads.is_empty() {
            continue;
        }
        let mut bins = Vec::new();
        for list in heads {
            let mut tally = BinTally::new(list.bin as u16);
            let mut e = list.first;
            while !w.budget.late()
                && let Some(c) = lists.chunk(w, e.wrapping_sub(CHUNK_HDR), true).filter(&mut once)
            {
                c.count_in(&mut tally);
                e = lists.unmasked(&c);
            }
            if tally.count > 0 {
                bins.push(tally);
            }
        }
        bins.sort_unstable_by_key(|b| b.index);
        out.caches.push(WalkedCache { tid: owner.get(&block).copied().unwrap_or(0), addr: block, bins });
    }
    if let Some(at) = joined {
        out.skipped.push(format!(
            "the rest of a list of free chunks: it is damaged at {at:#x}, where the list comes back to the same chunk. The \
             numbers for bins and caches stop there"
        ));
    }
    if w.budget.late {
        out.skipped.push(format!("some of the bins and caches: {DOES_NOT_FIT} {}", w.budget.time()));
    }
    out.caches.sort_unstable_by_key(|c| (c.tid, c.addr));
    // What malloc_trim(0) would give back.
    let trim = Trim {
        threshold: par.map_or(DEFAULT_TRIM_THRESHOLD, |p| p.trim_threshold),
        brk_page: match par.map_or(0, |p| p.thp_pagesize) {
            0 => PAGE,
            thp => thp,
        },
        heap_info: l.heap_info,
        brk_end: heap_vma.as_ref().map(|v| v.end),
        heaps: &heaps,
    };
    // The index is done with: the fast bins' chunks are flagged in place.
    drop(by_addr);
    for i in fast.iter() {
        raws[i].bits |= FAST;
    }
    let free = |r: &Raw| !r.top() && (!r.in_use() || r.fast());
    for (ai, (s, arena)) in states.iter().zip(out.arenas.iter_mut()).enumerate() {
        if s.mutex != 0 || s.unused() || damaged.contains(&ai) {
            continue;
        }
        let parts = segs[..classified].iter().filter(|g| g.arena == ai).map(|g| &raws[g.chunks.clone()]);
        match trim.ranges(arena.main, parts, &free, &mut || w.budget.late()) {
            Some(ranges) => arena.trim = ranges,
            None => {
                out.skipped.push(format!("what malloc_trim would give back: {DOES_NOT_FIT} {}", w.budget.time()));
                break;
            }
        }
    }
    out.params = par;
    out.regions.sort_unstable();
    let keep = segs.get(classified).map_or(raws.len(), |s| s.chunks.start);
    let structs = structs.into_keys().collect();
    Unfinished { walk: out, damaged, raws, keep, cached, unknown, mapped, l, structs, owner, cached_by }
}

/// How many chunks a walk reads at most to follow glibc's lists through memory
/// outside the heaps it walked (see [`Lists`]), each with a system call.
const LISTED_READS: u32 = 1 << 14;

/// glibc's lists of free chunks, followed through the chunks of the heaps walked
/// and through others:
///
/// - Blocks mapped on their own. A thread's cache keeps them too where the
///   program lets it keep blocks that large (`glibc.malloc.tcache_max`, from
///   glibc 2.42).
/// - Chunks in what the walk left out of a damaged heap. A list that leads there
///   and back would lose the chunks behind.
struct Lists<'a> {
    chunks: &'a Chunks<'a>,
    /// Whether the links of fast bins and caches are masked.
    safe_linking: bool,
    /// The blocks mapped on their own, in address order.
    mapped: &'a [Chunk],
    left_out: &'a [(u64, u64)],
    /// How many of these others may still be read.
    reads: u32,
}

/// A chunk that a list leads to.
struct Listed {
    addr: u64,
    /// Not known where the heap is damaged, if it is the chunk there whose size
    /// was written over.
    size: Option<u64>,
    /// The first word of its block, which leads on.
    link: u64,
    /// Its place among the chunks of the heaps walked, if it is one.
    read: Option<usize>,
}

impl Listed {
    /// Counts the chunk in `tally`, unless its size is not known.
    fn count_in(&self, tally: &mut BinTally) {
        if let Some(size) = self.size {
            tally.add(size);
        }
    }
}

impl Lists<'_> {
    /// The chunk at `addr`, if there is one. In a heap walked, it must look in
    /// use as `in_use` says.
    fn chunk(&mut self, w: &mut Window, addr: u64, in_use: bool) -> Option<Listed> {
        if let Some((i, c)) = self.chunks.at(addr) {
            let fits = c.in_use() == in_use && !c.top();
            return fits.then(|| Listed { addr, size: Some(c.size()), link: c.link, read: Some(i) });
        }
        let left_out = self.left_out.iter().find(|&&(s, e)| (s..e).contains(&addr));
        let end = match left_out {
            Some(&(_, end)) => end,
            None => {
                let block = &self.mapped[self.mapped.binary_search_by_key(&addr, |c| c.addr).ok()?];
                block.addr + block.size
            }
        };
        if !addr.is_multiple_of(16) || self.reads == 0 {
            return None;
        }
        self.reads -= 1;
        let b = read_bytes(w.mem, addr + 8, 16)?;
        // An impossible size says that no chunk is here, except right where the
        // walk found the damage: there is one, and its list leads on.
        let size = chunk_end(addr, word(&b, 0), end).map(|next| next - addr);
        let damaged = left_out.is_some_and(|&(at, _)| at == addr);
        (size.is_some() || damaged).then_some(Listed { addr, size, link: word(&b, 8), read: None })
    }

    /// The address that `c` leads to in a fast bin or a cache.
    fn unmasked(&self, c: &Listed) -> u64 {
        if self.safe_linking { ((c.addr + CHUNK_HDR) >> 12) ^ c.link } else { c.link }
    }
}

/// The chunks met along lists.
struct Met {
    /// Of those in the heaps walked.
    read: ChunkSet,
    others: HashSet<u64>,
}

impl Met {
    /// None yet, of `n` chunks in the heaps walked.
    fn new(n: usize) -> Met {
        Met { read: ChunkSet::new(n), others: HashSet::new() }
    }

    /// Adds `c`: whether it was not met before.
    fn insert(&mut self, c: &Listed) -> bool {
        match c.read {
            Some(i) => self.read.insert(i),
            None => self.others.insert(c.addr),
        }
    }
}

/// Whether the caches' links are masked (safe-linking), as their chains
/// say: each list's first chunk links to a cached chunk, or ends the list,
/// either way or the other. `None` when no chain tells.
fn masked_links(structs: &HashMap<u64, Vec<CacheList>>, by_addr: &Chunks) -> Option<bool> {
    let (mut masked, mut plain) = (0u32, 0u32);
    let cached = |e: u64| by_addr.get(e.wrapping_sub(CHUNK_HDR)).is_some_and(|c| c.in_use());
    for &CacheList { first: e, .. } in structs.values().flatten() {
        let Some(c) = by_addr.get(e.wrapping_sub(CHUNK_HDR)) else { continue };
        let link = c.link;
        masked += (link == e >> 12 || cached((e >> 12) ^ link)) as u32;
        plain += (link == 0 || cached(link)) as u32;
    }
    (masked != plain).then_some(masked > plain)
}
