//! `memlive core FILE`: a session on a core file, which shows one moment of a
//! program that is no more.
//!
//! The reader (`mlv_proc::corefile`) says what the file holds; here that is put
//! into the events and words the interface takes. The heap is walked, and the
//! code the threads were in is named, with the interface up already: both take
//! longer the larger the program is.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;

use anyhow::{Context, Result};
use mlv_core::heap::StackId;
use mlv_core::{Body, Collector, Event, Layers, Message, Source, fault};
use mlv_proc::corefile::{Cause, CoreFile, CoreMapping, Missing, Writer};
use mlv_proc::heapwalk;
use mlv_proc::stop::REGISTER_NAMES;
use mlv_tui::coreview::{CoreMap, CoreThread, CoreView};
use mlv_tui::{App, Processes, TargetSummary};

use crate::rewind::mem_available;

/// The session's one moment, as events have it.
const MOMENT: u64 = 1;

/// Memory each chunk of a heap takes in memlive, at most, while the walk and
/// the session's model both hold it: 65 bytes for chunks of 32 bytes, 150 for
/// chunks a page apart.
const BYTES_PER_CHUNK: u64 = 256;

/// Chunks walked where the kernel does not say how much memory is available.
const CHUNKS_BY_DEFAULT: u64 = 1 << 24;

/// How far above a thread's stack pointer its stack is looked for, when the
/// pointer is in no mapping: a thread out of stack has it below its last page.
const NEAR_THE_STACK: u64 = 1 << 20;

/// Opens the core file at `path` and shows it until the user leaves.
pub(super) fn open(path: &Path) -> Result<()> {
    let core = CoreFile::open(path).with_context(|| format!("opening {}", path.display()))?;
    mlv_tui::run_with(Processes::new(vec![session(Arc::new(core), path)]), None)
}

/// The session of `core`: what the file says at once is in it, and what takes
/// longer comes through the channel.
fn session(core: Arc<CoreFile>, path: &Path) -> (App, Receiver<Message>) {
    let target = TargetSummary {
        pid: core.pid,
        name: core.name.to_string(),
        cmdline: core.arguments.clone().or_else(|| core.program.as_ref().map(|p| p.to_string())).unwrap_or_default(),
        launched: false,
        residency: String::new(),
        events: String::new(),
        parent: None,
        arch: std::env::consts::ARCH.into(),
        page_size: 4096,
    };
    let mut app = App::new(target)
        .with_memory(Box::new(core.memory()))
        .with_contents(Arc::new(core.contents()))
        .with_pointer_scanner(Arc::new(core.pointers()))
        .with_symbols(Arc::new(mlv_trace::inspect::ElfSymbols::of_core(core.clone())));
    app.ingest(Message::Events(events(&core)));
    let app = app.with_core(view(&core, path));
    let (tx, rx) = mpsc::sync_channel(mlv_core::event::PIPELINE_DEPTH);
    beside(Collector::Symbols, "mlv-names", core.clone(), tx.clone(), name_code);
    beside(Collector::Walker, "mlv-walk", core, tx, walk);
    (app, rx)
}

/// Runs `work` on a thread of its own, named `name`, which sends what it finds
/// to the session. That it could not start, or panicked, is told there as a
/// failure of collector `of`.
fn beside(
    of: Collector,
    name: &str,
    core: Arc<CoreFile>,
    out: SyncSender<Message>,
    work: fn(&CoreFile, &SyncSender<Message>),
) {
    let failed = out.clone();
    let run = move || {
        fault::guard_sending(of, Layers::NONE, || MOMENT, &out, || work(&core, &out));
    };
    if let Err(e) = thread::Builder::new().name(name.into()).spawn(run) {
        let _ = failed.send(Message::warning(MOMENT, of, format!("could not start: {e}")));
    }
}

/// What the model is made of: the mappings, the threads with their stack
/// pointers, and the code each was in as a call stack of one frame.
fn events(core: &CoreFile) -> Vec<Event> {
    let event = |body| Event::new(MOMENT, Source::ProcPoll, body);
    let mut out: Vec<Event> = core.mappings.iter().map(|m| event(Body::map(m.vma.clone()))).collect();
    for (i, t) in core.threads.iter().enumerate() {
        // The main thread's name is the only one a core file has.
        let name = if t.tid == core.pid { core.name.clone() } else { "".into() };
        out.push(event(Body::ThreadStart { tid: t.tid, name }));
        out.push(event(Body::StackPointer { tid: t.tid, sp: t.sp() }));
        out.push(event(Body::Stack { id: stack_id(i), frames: vec![t.ip], cut: true }));
    }
    out
}

/// The number of the stack that stands for the code thread `i` was in.
fn stack_id(i: usize) -> StackId {
    i as StackId + 1
}

/// Walks the heap and sends what it found, or why it cannot be walked.
fn walk(core: &CoreFile, out: &SyncSender<Message>) {
    // As many chunks as half of the memory available has room for.
    let room = mem_available().map_or(CHUNKS_BY_DEFAULT, |bytes| bytes / 2 / BYTES_PER_CHUNK);
    let walked = match &core.glibc {
        Ok(glibc) => heapwalk::walk_for_good(&core.memory(), &core.vmas(), &core.threads, glibc, room)
            .map_err(|e| format!("{e:#}")),
        Err(why) => Err(why.clone()),
    };
    let _ = out.send(match walked {
        Ok(walk) => Message::Events(vec![Event::new(MOMENT, Source::Walker, Body::HeapWalk(Arc::new(walk)))]),
        Err(why) => Message::warning(MOMENT, Collector::Walker, format!("the heap cannot be walked: {why}")),
    });
}

/// Names the code the threads were in, from the files that are the very ones
/// the program had: that of the thread with the signal first.
fn name_code(core: &CoreFile, out: &SyncSender<Message>) {
    let mut files: Vec<(u64, Vec<(StackId, u64)>)> = Vec::new();
    let mut at: HashMap<u64, usize> = HashMap::new();
    for (i, t) in core.threads.iter().enumerate() {
        let Some(v) = core.mapping(t.ip).map(|m| &m.vma).filter(|v| v.inode != 0) else { continue };
        let n = *at.entry(v.inode).or_insert_with(|| {
            files.push((v.inode, Vec::new()));
            files.len() - 1
        });
        files[n].1.push((stack_id(i), t.ip - v.start + v.offset));
    }
    for (number, places) in files {
        let Ok(file) = core.file(number) else { continue };
        let offsets: Vec<u64> = places.iter().map(|&(_, offset)| offset).collect();
        let names = mlv_trace::symbols::names_in_file(&file, &offsets);
        let named = places.iter().zip(names).filter_map(|(&(id, _), name)| {
            Some(Event::new(MOMENT, Collector::Symbols.source(), Body::StackNames { id, names: vec![name?] }))
        });
        if out.send(Message::Events(named.collect())).is_err() {
            return;
        }
    }
}

/// What the interface shows of `core` besides its model.
fn view(core: &CoreFile, path: &Path) -> CoreView {
    let mut reasons = Reasons::default();
    let places = Places::of(core);
    let mappings = core.mappings.iter().map(|m| {
        let text = m.access.to_string();
        CoreMap {
            start: m.vma.start,
            end: m.vma.end,
            access: text.as_bytes().try_into().expect("three letters"),
            as_loaded: m.access.as_loaded,
            held: m.held,
            from_file: m.from_file,
            missing: reasons.why_missing(core, m),
        }
    });
    let threads = core.threads.iter().enumerate().map(|(i, t)| CoreThread {
        tid: t.tid,
        ip: t.ip,
        place: places.name(core, t.ip),
        stack: stack_id(i),
        sp: t.sp(),
        regs: t.regs.to_vec(),
    });
    CoreView {
        file: path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        writer: match core.writer {
            Writer::Kernel => "the kernel",
            Writer::Gdb => "gdb",
            Writer::Other => "another program",
        },
        signal: core.signal.as_ref().map(|s| match s.address() {
            Some(addr) => format!("{} at {addr:#x}", s.short_name()),
            None => s.short_name().into(),
        }),
        what: what_happened(core),
        more: full_stack(core).or_else(|| bad_jump(core)).into_iter().collect(),
        start: start(core),
        mappings: mappings.collect(),
        omits: !core.lists_every_mapping(),
        known: core.known(),
        threads: threads.collect(),
        registers: &REGISTER_NAMES,
        missing: core.missing.clone(),
    }
}

/// The signal, the address it names, and what that means.
fn what_happened(core: &CoreFile) -> String {
    let Some(signal) = &core.signal else {
        return match (core.writer, core.threads.is_empty()) {
            (_, true) => "which signal ended the program is not in the file".into(),
            (Writer::Gdb, _) => "no signal: gdb had stopped the program to write this file".into(),
            _ => "no signal: the program was stopped for this file alone".into(),
        };
    };
    let name = signal.name();
    let did = match core.writer {
        Writer::Gdb => "had stopped the program when gdb wrote this file",
        _ => "ended the program",
    };
    match &signal.cause {
        Cause::At { addr, why, code } if signal.at_instruction() => {
            format!("{name} {did}, at the instruction {addr:#x}: {why} ({code})")
        }
        // The kernel says so of a guard page inside a mapping too, where glibc
        // 2.42 and later keeps those of its threads' stacks.
        Cause::At { addr, code: code @ "SEGV_MAPERR", .. } if core.mapping(*addr).is_some() => {
            format!("{name} at {addr:#x} {did}: a guard page inside the mapping there ({code})")
        }
        Cause::At { addr, why, code } => format!("{name} at {addr:#x} {did}: {why} ({code})"),
        Cause::Kernel { why } => format!("{name} {did}: {why}"),
        Cause::Sent { .. } if signal.from_itself(core.pid) && signal.is_abort() => {
            format!("{name} {did}: it called abort() (a failed assertion, an uncaught exception, or a damaged heap)")
        }
        Cause::Sent { .. } if signal.from_itself(core.pid) => format!("{name} {did}, which had sent it to itself"),
        // Its sender is in no process the program could have named.
        Cause::Sent { pid: 0, .. } => format!("{name} {did}: it came from outside the program's container"),
        Cause::Sent { pid, uid, how } => format!("{name} {did}: process {pid} of user {uid} sent it {how}"),
        Cause::Seccomp { call } => format!("{name} {did}: a seccomp filter refused its system call {call}"),
        Cause::NotSaid => format!("{name} {did}; why it came is not in the file"),
    }
}

/// Says that the thread with the signal has no stack left, if it could not use
/// memory at its stack pointer, where there is some as long as there is stack.
/// Code run from the stack fails there too, for another reason.
fn full_stack(core: &CoreFile) -> Option<String> {
    let (signal, thread) = (core.signal.as_ref()?, core.threads.first()?);
    let addr = signal.address().filter(|&a| !signal.at_instruction() && a != thread.ip)?;
    (addr.abs_diff(thread.sp()) < 64 << 10)
        .then(|| "that address is at the thread's stack pointer: its stack is full, most likely".into())
}

/// Says that the thread with the signal had gone where no code is, if it could
/// not run the very instruction it was at.
fn bad_jump(core: &CoreFile) -> Option<String> {
    let (signal, thread) = (core.signal.as_ref()?, core.threads.first()?);
    (signal.address() == Some(thread.ip) && !signal.at_instruction())
        .then(|| "no code can run there: a bad function pointer or return address led to it, most likely".into())
}

/// Where the map starts: at the address the signal names, if memory is there.
/// Otherwise at the stack of the thread that got it, which holds what led to
/// it: the variables of the function it was in, and where that was called from.
/// None without a signal, when no place is more telling than another.
fn start(core: &CoreFile) -> Option<(u64, String)> {
    let (signal, thread) = (core.signal.as_ref()?, core.threads.first()?);
    let is_mapped = |addr: u64| core.mapping(addr).is_some();
    let why = match signal.address() {
        Some(addr) if is_mapped(addr) => {
            let what = if addr == thread.ip { "the instruction that failed" } else { "the address the signal names" };
            return Some((addr, what.into()));
        }
        // Where the file can leave mappings out, the signal's code decides.
        Some(addr) if core.lists_every_mapping() || matches!(signal.cause, Cause::At { code: "SEGV_MAPERR", .. }) => {
            format!(": nothing is mapped at {addr:#x}")
        }
        Some(addr) => format!(": the file lists no mapping at {addr:#x}"),
        None => String::new(),
    };
    let sp = thread.sp();
    if is_mapped(sp) {
        return Some((sp, format!("the thread's stack pointer{why}")));
    }
    let above = core.mappings.iter().find(|m| m.vma.start > sp).map(|m| &m.vma);
    if let Some(v) = above.filter(|v| v.perms.write && v.start - sp <= NEAR_THE_STACK) {
        return Some((v.start, format!("the last page of the thread's stack{why}")));
    }
    is_mapped(thread.ip).then(|| (thread.ip, format!("the instruction the thread was at{why}")))
}

/// Why contents are not known, in words kept once each: a program can have a
/// million mappings.
#[derive(Default)]
struct Reasons(HashMap<String, Arc<str>>);

impl Reasons {
    fn why_missing(&mut self, core: &CoreFile, m: &CoreMapping) -> Option<Arc<str>> {
        let why = match m.missing? {
            Missing::CutOff => "cut off: the file ends before them".to_string(),
            Missing::Lost => "gdb could not read them and wrote zeros".into(),
            Missing::LeftOut => {
                // A program's code can be read from its file, if that is there.
                let file = core.file_info(m.vma.inode).filter(|_| !m.vma.perms.write);
                match file.and_then(|f| f.on_disk.why_not()) {
                    Some(why) => format!("left out; {why}"),
                    None => "left out of the core file".into(),
                }
            }
        };
        Some(self.0.entry(why).or_insert_with_key(|why| why.as_str().into()).clone())
    }
}

/// Where each file the program had mapped begins in its memory.
struct Places {
    /// For each mapping, in the core file's order, where the file it is of was
    /// loaded: the nearest place below that has the file's first byte.
    loaded: BTreeMap<u64, u64>,
}

impl Places {
    fn of(core: &CoreFile) -> Places {
        let mut first: HashMap<u64, u64> = HashMap::new();
        let mut loaded = BTreeMap::new();
        for v in core.mappings.iter().map(|m| &m.vma).filter(|v| v.inode != 0) {
            if v.offset == 0 {
                first.insert(v.inode, v.start);
            }
            if let Some(&base) = first.get(&v.inode) {
                loaded.insert(v.start, base);
            }
        }
        Places { loaded }
    }

    /// `addr` as the file mapped there and how far it is from where that was
    /// loaded, which is what `addr2line` takes: "libc.so.6+0x9cf2".
    fn name(&self, core: &CoreFile, addr: u64) -> String {
        let Some(v) = core.mapping(addr).map(|m| &m.vma) else { return "no mapping".into() };
        let base = self.loaded.get(&v.start).copied().unwrap_or(v.start);
        let name = v.display_name();
        let name = name.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or(name);
        format!("{name}+{:#x}", addr - base)
    }
}

#[cfg(test)]
mod tests {
    use mlv_testkit::corefile::{HEAP, Image, PAGE, PROGRAM, STACK, THREADS, gdb, kernel, siginfo, thread};

    use super::*;

    /// `image` opened, from a file removed at once.
    fn open(image: &Image) -> CoreFile {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let name = format!("memlive-core-words-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, image.bytes()).unwrap();
        let core = CoreFile::open(&path);
        std::fs::remove_file(&path).unwrap();
        core.unwrap()
    }

    /// The kernel's file of a program that got the signal `info` says, its one
    /// thread at `ip` with its stack pointer at `sp`.
    fn ended(info: (i32, i32, u64), ip: u64, sp: u64) -> CoreFile {
        let mut image = kernel(b"/no/such/prog");
        image.notes.retain(|n| ![1, 0x401, 0x5349_4749].contains(&n.1));
        thread(&mut image, 11, info.0 as u16, ip, sp, HEAP);
        image.note(b"CORE\0", 0x5349_4749, siginfo(info.0, info.1, info.2));
        open(&image)
    }

    const CODE: u64 = PROGRAM + PAGE + 8;
    const SP: u64 = STACK + 0x1000;

    /// What ended the program is said as the signal's code has it, and the map
    /// starts where memory is: at the address, or at the thread's stack.
    #[test]
    fn each_end_is_said_and_shown_where_it_was() {
        let cases = [
            ((11, 1, 0x10), "SIGSEGV (11) at 0x10 ended the program: no memory is mapped there (SEGV_MAPERR)", SP),
            (
                (11, 2, PROGRAM + 0x20),
                "SIGSEGV (11) at 0x555500000020 ended the program: the mapping there does not allow it (SEGV_ACCERR)",
                PROGRAM + 0x20,
            ),
            // The sender's process and user ids lie where an address would.
            (
                (11, 0, 236 | 1000 << 32),
                "SIGSEGV (11) ended the program: process 236 of user 1000 sent it with kill",
                SP,
            ),
            ((3, 0, 0), "SIGQUIT (3) ended the program: it came from outside the program's container", SP),
            (
                (6, -6, 11),
                "SIGABRT (6) ended the program: it called abort() (a failed assertion, an uncaught exception, or a \
                 damaged heap)",
                SP,
            ),
            ((3, -6, 11), "SIGQUIT (3) ended the program, which had sent it to itself", SP),
            (
                (8, 1, CODE),
                "SIGFPE (8) ended the program, at the instruction 0x555500001008: an integer divided by zero \
                 (FPE_INTDIV)",
                CODE,
            ),
            (
                (11, 0x80, 0),
                "SIGSEGV (11) ended the program: the processor named no address: a damaged pointer, most often",
                SP,
            ),
        ];
        for (info, said, at) in cases {
            let core = ended(info, CODE, SP);
            assert_eq!(what_happened(&core), said);
            assert_eq!(start(&core).map(|(at, _)| at), Some(at), "{said}");
            assert_eq!(full_stack(&core), None, "{said}");
        }
    }

    /// A thread out of stack is told by its stack pointer, at the address it
    /// could not use: past the mapping's end, in a guard mapping, or at a guard
    /// page inside the mapping of its stack. Code run from the stack is another
    /// thing.
    #[test]
    fn a_full_stack_is_told() {
        let below = ended((11, 1, STACK - 0x18), CODE, STACK - 0x10);
        assert!(full_stack(&below).is_some());
        let (at, what) = start(&below).unwrap();
        assert_eq!((at, what.contains("the last page of the thread's stack")), (STACK, true), "{what}");
        let guard = ended((11, 2, THREADS + 0xff8), CODE, THREADS + 0xff8);
        assert!(full_stack(&guard).is_some() && start(&guard).unwrap().0 == THREADS + 0xff8);
        let inside = ended((11, 1, THREADS + PAGE), CODE, THREADS + PAGE);
        assert!(full_stack(&inside).is_some());
        assert!(what_happened(&inside).contains("a guard page inside the mapping there"), "{}", what_happened(&inside));
        let jumped = ended((11, 2, SP + 0x40), SP + 0x40, SP);
        assert!(full_stack(&jumped).is_none() && bad_jump(&jumped).is_some());
    }

    /// A call of a bad pointer is told by the instruction that could not be
    /// read, wherever that is; an instruction that failed is none.
    #[test]
    fn a_call_of_a_bad_pointer_is_told() {
        for ip in [0, 0x1234, HEAP + 0x20] {
            let core = ended((11, 1, ip), ip, SP);
            assert_eq!(view(&core, Path::new("/tmp/core.1")).more.len(), 1, "{ip:#x}");
        }
        for info in [(11, 1, 0x10), (8, 1, CODE), (11, 0x80, 0)] {
            assert_eq!(bad_jump(&ended(info, CODE, SP)), None, "{info:x?}");
        }
    }

    /// gdb's file of a program that got no signal says so, and starts nowhere in
    /// particular; of one that did, that it had stopped the program. Where it
    /// lists no mapping, that is what is said.
    #[test]
    fn a_file_of_gdbs_is_worded_for_what_gdb_tells() {
        let mut image = gdb(b"/no/such/prog");
        let core = open(&image);
        assert!(what_happened(&core).starts_with("SIGSEGV (11) at 0x10 had stopped the program when gdb wrote this"));
        assert!(view(&core, Path::new("/tmp/core.1")).omits);
        image.notes.iter_mut().find(|n| n.1 == 0x5349_4749).unwrap().2 = siginfo(11, 2, 0x7e00_0000_0000);
        assert!(start(&open(&image)).unwrap().1.contains("the file lists no mapping at 0x7e0000000000"));
        image.notes.retain(|n| ![1, 0x401, 0x5349_4749].contains(&n.1));
        thread(&mut image, 11, 0, CODE, SP, HEAP);
        let core = open(&image);
        assert_eq!(what_happened(&core), "no signal: gdb had stopped the program to write this file");
        assert_eq!((start(&core), full_stack(&core)), (None, None));
    }

    /// Where a thread was is named as `addr2line` takes it: from where its file
    /// was loaded.
    #[test]
    fn code_is_placed_from_where_its_file_was_loaded() {
        let core = ended((11, 1, 0x10), CODE, SP);
        let places = Places::of(&core);
        assert_eq!(places.name(&core, CODE), "prog+0x1008");
        assert_eq!(places.name(&core, PROGRAM + 3 * PAGE), "prog+0x3000");
        assert_eq!(places.name(&core, HEAP + 0x20), "[anon]+0x20");
        assert_eq!(places.name(&core, 0x10), "no mapping");
        let view = view(&core, Path::new("/tmp/core.1"));
        assert_eq!((view.file.as_str(), view.threads[0].place.as_str()), ("core.1", "prog+0x1008"));
        let code = view.mapping(CODE).unwrap();
        assert_eq!(code.access(), "r-x");
        let why = "left out; the file at its path was not read: No such file or directory (os error 2)";
        assert_eq!(code.missing.as_deref(), Some(why));
    }
}
