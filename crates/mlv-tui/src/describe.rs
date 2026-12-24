//! What an event did, in a sentence: said after a step to it, of a change of
//! the watched cell, and of the moment a history goes to. And which events
//! say what the program did, rather than what memlive measured.

use mlv_core::heap::{Omitted, StackId};
use mlv_core::units::{counted, format_size};
use mlv_core::{Body, Event, Gap, Model, Source};

use crate::heapview::{call_site_name, site_text};

/// Names the function behind a call stack, where it is known.
pub type SiteOf<'a> = &'a dyn Fn(StackId) -> Option<String>;

/// Whether `e` says what the program did, or that what it did is not known, or
/// is something that was asked for: a mark, memory that was saved. The others are
/// memlive's own: what it measured, the call stacks it named, its messages. In
/// the recording of a quiet program most events are.
pub fn is_programs(e: &Event) -> bool {
    match &e.body {
        Body::Map { .. }
        | Body::Unmap { .. }
        | Body::Protect { .. }
        | Body::Remap { .. }
        | Body::Discard { .. }
        | Body::ThreadStart { .. }
        | Body::ThreadExit { .. }
        | Body::ThreadRename { .. }
        | Body::ThreadStack { .. }
        | Body::Fork { .. }
        | Body::Exec { .. }
        | Body::Exit(_)
        | Body::Mark { .. }
        | Body::Alloc { .. }
        | Body::Free { .. }
        | Body::Realloc { .. }
        | Body::PoolAlloc { .. }
        | Body::PoolFree { .. }
        | Body::Contents(_)
        | Body::Gap { .. } => true,
        Body::Lost { loss, count } => loss.noted() && *count > 0,
        Body::PageRuns { .. }
        | Body::Usage(_)
        | Body::Counters(_)
        | Body::StackPointer { .. }
        | Body::Rss { .. }
        | Body::Warning { .. }
        | Body::Fault { .. }
        | Body::Collection { .. }
        | Body::VmaSync(_)
        | Body::Synced { .. }
        | Body::HeapTraced { .. }
        | Body::SmallBlocksLeftOut { .. }
        | Body::Stack { .. }
        | Body::StackNames { .. }
        | Body::TracerCost { .. }
        | Body::HeapWalk(_)
        | Body::Accesses(_)
        | Body::Sharing { .. }
        | Body::ExitScan(_) => false,
    }
}

/// Whether `e` only repeats what `before`, the model without it, shows
/// already. Two collectors can report one thing: the agent a thread as it
/// starts, and the next look at /proc the same thread.
pub fn repeats(e: &Event, before: &Model) -> bool {
    match &e.body {
        Body::ThreadStart { tid, name } => before.threads().get(tid).is_some_and(|t| t.name == *name),
        Body::ThreadRename { tid, name } => before.threads().get(tid).is_none_or(|t| t.name == *name),
        Body::ThreadExit { tid } => !before.threads().contains_key(tid),
        Body::Fork { child, .. } => before.children().lists(*child),
        Body::Unmap { start, len, .. } if from_proc(e) => {
            before.overlapping(*start, start.saturating_add(*len)).next().is_none()
        }
        // The same memory, of which /proc tells the file's name, say.
        Body::Map { vma, .. } if from_proc(e) => {
            before.vma_at(vma.start).is_some_and(|v| v.end >= vma.end && v.perms == vma.perms)
        }
        _ => false,
    }
}

/// Whether `e` is a change found in /proc, rather than seen as it happened.
fn from_proc(e: &Event) -> bool {
    matches!(e.src, Source::ProcPoll | Source::Reconcile)
}

/// What `e` did, in words that follow "event 12: ". `model` is the one without
/// the event, if there is one, for it still knows the name of the thread that
/// ends and the size of the block that is freed. Without them the sentence says
/// less.
pub fn describe(e: &Event, model: &Model, site: SiteOf) -> String {
    let who = if e.tid == 0 { "the program".to_string() } else { thread(e.tid, model) };
    let within = |stack: StackId| site(stack).map_or(String::new(), |f| format!(" in {f}"));
    let span = |start: u64, len: u64| format!("{start:#x}-{:#x}", start.saturating_add(len));
    match &e.body {
        Body::Map { vma: v, stack } => format!(
            "{who} mapped {} at {:#x}-{:#x} ({}, {}){}",
            format_size(v.len()),
            v.start,
            v.end,
            v.perms,
            v.display_name(),
            within(*stack)
        ),
        Body::Unmap { start, len, stack } => {
            let name = model.overlapping(*start, start.saturating_add(*len)).next();
            let name = name.map_or(String::new(), |v| format!(" ({})", v.display_name()));
            format!("{who} unmapped {} at {}{name}{}", format_size(*len), span(*start, *len), within(*stack))
        }
        Body::Protect { start, len, perms, stack } => {
            let old = model.vma_at(*start).filter(|v| v.perms != *perms);
            let old = old.map_or(String::new(), |v| format!(" from {}", v.perms));
            format!("{who} changed the permissions of {}{old} to {perms}{}", span(*start, *len), within(*stack))
        }
        Body::Remap { old_start, old_len, new_start, new_len, stack, .. } if old_start == new_start => format!(
            "{who} resized the mapping at {old_start:#x} from {} to {}{}",
            format_size(*old_len),
            format_size(*new_len),
            within(*stack)
        ),
        Body::Remap { old_start, old_len, new_start, new_len, stack, .. } => format!(
            "{who} moved the mapping at {} to {}{}",
            span(*old_start, *old_len),
            span(*new_start, *new_len),
            within(*stack)
        ),
        Body::Discard { start, len, stack } => format!(
            "{who} gave the memory behind {} ({}) back to the system{}. It stays mapped",
            span(*start, *len),
            format_size(*len),
            within(*stack)
        ),
        Body::ThreadStart { tid, name } => match model.threads().get(tid).filter(|t| t.name != *name) {
            Some(_) => format!("{} is now called {name}", thread(*tid, model)),
            None if name.is_empty() => format!("thread {tid} started"),
            None => format!("thread {tid} ({name}) started"),
        },
        Body::ThreadExit { tid } => format!("{} ended", thread(*tid, model)),
        Body::ThreadRename { tid, name } => format!("{} is now called {name}", thread(*tid, model)),
        // Of a thread made with `clone`, only the top of the stack is known.
        Body::ThreadStack { tid, start: 0, end, .. } => {
            format!("{} got a stack that ends at {end:#x}", thread(*tid, model))
        }
        Body::ThreadStack { tid, start, end, .. } => {
            let size = format_size(end.saturating_sub(*start));
            format!("{} got a stack of {size} at {start:#x}-{end:#x}", thread(*tid, model))
        }
        Body::Fork { child, name } => format!("{who} started the child process {child} ({name})"),
        Body::Exec { name } => format!("the process now runs {name}"),
        Body::Exit(info) => format!("the program {}", info.sentence()),
        Body::Mark { label } if label.starts_with("mark ") => format!("{label} was set"),
        Body::Mark { label } => format!("the mark {label} was set"),
        Body::Alloc { addr, size, stack } => allocated(&who, *addr, *size, &within(*stack)),
        Body::Free { addr, size, stack } => freed(&who, *addr, *size, &within(*stack), model, site),
        Body::Realloc { old: 0, new, size, stack, .. } => allocated(&who, *new, *size, &within(*stack)),
        Body::Realloc { old, new: 0, size: 0, stack, .. } => freed(&who, *old, None, &within(*stack), model, site),
        Body::Realloc { old, new: 0, size, stack, .. } => {
            format!("{who} asked for {} for the block at {old:#x}{}, but got none", bytes(*size), within(*stack))
        }
        Body::Realloc { old, new, size, stack, .. } => {
            let from = model.heap().at(*old).filter(|(at, _)| at == old).map(|(_, al)| al.size);
            let from = from.map_or(String::new(), |size| format!(" from {}", bytes(size)));
            let moved = if old == new { String::new() } else { format!(", which moved it to {new:#x}") };
            format!("{who} resized the block at {old:#x}{from} to {}{moved}{}", bytes(*size), within(*stack))
        }
        Body::PoolAlloc { pool, addr, size, stack } => {
            format!("{who} allocated {} at {addr:#x} from its pool {pool}{}", bytes(*size), within(*stack))
        }
        Body::PoolFree { pool, addr } => format!("{who} freed the block at {addr:#x} of its pool {pool}"),
        Body::Lost { loss, count } => loss.told(*count),
        Body::Gap { events, .. } => {
            let are = if *events == 1 { "is" } else { "are" };
            format!("{} {are} missing here, because the recording is damaged", Gap::count_of(*events))
        }
        Body::PageRuns { .. } => "pages were moved into or out of RAM".to_string(),
        Body::Usage(_) | Body::Counters(_) | Body::Rss { .. } => {
            "memlive read how much memory the program uses".to_string()
        }
        Body::StackPointer { tid, .. } => format!("memlive read how much of its stack {} uses", thread(*tid, model)),
        Body::Warning { from, text } => format!("{}: {text}", from.describe()),
        Body::Fault { from, text, .. } => format!("{} stopped: {text}", from.describe()),
        Body::Collection { method } => format!("the data now comes from: {method}"),
        Body::VmaSync(_) | Body::Synced { .. } => "memlive compared the mappings with /proc".to_string(),
        Body::HeapTraced { .. } => "memlive started to trace allocations".to_string(),
        Body::SmallBlocksLeftOut { min_size } => Omitted::SmallerThan(*min_size).to_string(),
        Body::Stack { .. } | Body::StackNames { .. } => "memlive looked up a call stack".to_string(),
        Body::TracerCost { .. } => "memlive measured what tracing costs the program".to_string(),
        Body::HeapWalk(_) => "memlive walked the heap".to_string(),
        Body::Accesses(_) => "memlive checked which pages the program had used".to_string(),
        Body::Sharing { .. } => "memlive checked which pages are shared".to_string(),
        Body::Contents(c) => format!("the contents of {:#x}-{:#x} were saved at {}", c.start, c.end, c.label),
        Body::ExitScan(scan) => scan.describe(),
    }
}

/// The function behind `stack`, which `e` speaks of, by the first of `models`
/// that has its names.
pub fn code_behind(e: &Event, stack: StackId, models: &[&Model]) -> Option<String> {
    let model = models.iter().find(|m| m.heap().stack(stack).is_some_and(|st| st.is_named()))?;
    Some(match e.body.call_stack() {
        Some(_) => call_site_name(model, stack),
        None => site_text(model.heap(), stack),
    })
}

/// "thread 12 (worker)", or without the name where `model` does not know it.
pub(crate) fn thread(tid: u32, model: &Model) -> String {
    match model.threads().get(&tid).filter(|t| !t.name.is_empty()) {
        Some(t) => format!("thread {tid} ({})", t.name),
        None => format!("thread {tid}"),
    }
}

/// The size of a block, exact as long as that is easy to read.
fn bytes(n: u64) -> String {
    if n < 10_000 { counted(n, "byte") } else { format_size(n) }
}

fn allocated(who: &str, addr: u64, size: u64, within: &str) -> String {
    match addr {
        0 => format!("{who} asked for {}{within}, but got none", bytes(size)),
        _ => format!("{who} allocated {} at {addr:#x}{within}", bytes(size)),
    }
}

/// `usable` is the size that the allocator had made the block, which can be more
/// than the program asked for.
fn freed(who: &str, addr: u64, usable: Option<u64>, within: &str, model: &Model, site: SiteOf) -> String {
    match model.heap().at(addr).filter(|(at, _)| *at == addr) {
        Some((_, al)) => {
            let made = site(al.stack).map_or(String::new(), |f| format!(". It was allocated in {f}"));
            format!("{who} freed {} at {addr:#x}{within}{made}", bytes(al.size))
        }
        None => match usable {
            Some(n) => format!("{who} freed a block of up to {} at {addr:#x}{within}", bytes(n)),
            None => format!("{who} freed the block at {addr:#x}{within}"),
        },
    }
}
