//! `memlive core FILE`: a session on a core file, which shows one moment of a
//! program that is no more.
//!
//! The reader (`mlv_proc::corefile`) says what the file holds; here that is put
//! into the events and words the interface takes. The heap is walked, and the
//! threads' stacks are followed and their functions named, with the interface
//! up already: all that takes longer the larger the program is.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mlv_core::heap::StackId;
use mlv_core::{Body, Collector, Event, Layers, Message, Source, fault};
use mlv_proc::corefile::{Cause, CoreFile, CoreMapping, FileInfo, Missing, OnDisk, Writer};
use mlv_proc::heapwalk;
use mlv_proc::stop::REGISTER_NAMES;
use mlv_trace::corestack::{CoreNames, CoreUnwinder, FrameKind};
use mlv_trace::lastwords::last_words;
use mlv_tui::corestack::{CoreFrame, CoreStack};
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

/// Opens the core file at `path` and shows it until the user leaves. The
/// program and its libraries are looked for in the directories `named` too.
pub(super) fn open(path: &Path, named: &[PathBuf]) -> Result<()> {
    if let Some(other) = named.iter().find(|dir| !dir.is_dir()) {
        bail!("--files needs a directory, but {} is not one", other.display());
    }
    let core = CoreFile::open_with(path, named).with_context(|| format!("cannot open {}", path.display()))?;
    let mut stopping = mlv_tui::run_holding(Processes::new(vec![session(Arc::new(core), path)]), None)?;
    let (result, ends) = (stopping.result.take().unwrap_or(Ok(())), std::mem::take(&mut stopping.ends));
    drop(stopping);
    // The screens saved with `S`.
    for line in ends.iter().flat_map(|e| &e.saved) {
        say!("{line}");
    }
    result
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
        boot: String::new(),
    };
    let symbols = Arc::new(mlv_trace::inspect::ElfSymbols::of_core(core.clone()));
    let mut app = App::new(target)
        .with_memory(Box::new(core.memory()))
        .with_contents(Arc::new(core.contents()))
        .with_ripples(Arc::new(core.contents()))
        .with_pointer_scanner(Arc::new(core.pointers().with_names(symbols.clone())))
        .with_symbols(symbols);
    app.ingest(Message::Events(events(&core)));
    let view = view(&core, path);
    let walked: Vec<_> = view.threads.iter().map(|t| t.walked.clone()).collect();
    let said = view.said.clone();
    let app = app.with_core(view);
    let (tx, rx) = mpsc::sync_channel(mlv_core::event::PIPELINE_DEPTH);
    beside(Collector::Symbols, "mlv-stacks", core.clone(), tx.clone(), move |core, out| {
        follow_stacks(core, &walked, &said, out);
    });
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
    work: impl FnOnce(&CoreFile, &SyncSender<Message>) + Send + 'static,
) {
    let failed = out.clone();
    let run = move || {
        fault::guard_sending(of, Layers::NONE, || MOMENT, &out, || work(&core, &out));
    };
    if let Err(e) = thread::Builder::new().name(name.into()).spawn(run) {
        let _ = failed.send(Message::warning(MOMENT, of, format!("could not start: {e}")));
    }
}

/// What the model is made of: the mappings, and the threads with their stack
/// pointers.
fn events(core: &CoreFile) -> Vec<Event> {
    let event = |body| Event::new(MOMENT, Source::ProcPoll, body);
    let mut out: Vec<Event> = core.mappings.iter().map(|m| event(Body::map(m.vma.clone()))).collect();
    for t in &core.threads {
        // The main thread's name is the only one a core file has.
        let name = if t.tid == core.pid { core.name.clone() } else { "".into() };
        out.push(event(Body::ThreadStart { tid: t.tid, name }));
        out.push(event(Body::StackPointer { tid: t.tid, sp: t.sp() }));
    }
    out
}

/// The number of the call stack of thread `i`.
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
        Err(why) => Message::warning(MOMENT, Collector::Walker, format!("memlive cannot read the heap: {why}")),
    });
}

/// How often to look whether a debug file that is fetched has come.
const FILES_EVERY: Duration = Duration::from_millis(200);

/// Threads whose stacks are sent in one message at most.
const STACKS_AT_ONCE: usize = 256;

/// Follows the threads' stacks and names their functions, that of the thread
/// with the signal before all others. Each stack goes into its place among
/// `walked`, before the event that has its return addresses is sent, and what
/// glibc said into `said`.
fn follow_stacks(
    core: &CoreFile,
    walked: &[Arc<OnceLock<CoreStack>>],
    said: &OnceLock<String>,
    out: &SyncSender<Message>,
) {
    let (mut unwinder, mut names) = (CoreUnwinder::new(core), CoreNames::new(core));
    let event = |body| Event::new(MOMENT, Collector::Symbols.source(), body);
    let warning = |text: String| Event::warning(MOMENT, Collector::Symbols, text);
    let say = |names: &mut CoreNames| {
        let said: Vec<Event> = names.said().into_iter().map(warning).collect();
        said.is_empty() || out.send(Message::Events(said)).is_ok()
    };
    let mut all = Vec::new();
    let crashed = core.threads.len().min(1);
    for threads in [0..crashed, crashed..core.threads.len()] {
        let is_crashed = threads.start == 0;
        let mut stacks = Vec::new();
        for (i, walked) in threads.clone().zip(&walked[threads]) {
            let stack = unwinder.walk(&core.threads[i]);
            let frame = |f: &mlv_trace::corestack::CoreFrame| CoreFrame {
                ip: f.ip,
                sp: f.sp,
                end: f.end,
                returns_at: f.returns_at,
                signal: f.kind == FrameKind::Signal,
            };
            let _ = walked.set(CoreStack::new(stack.frames.iter().map(frame).collect(), stack.cut.clone()));
            stacks.push((stack_id(i), stack));
        }
        // They are there in a moment; the files with the names can be large.
        for stacks in stacks.chunks(STACKS_AT_ONCE) {
            let frames = |(id, stack): &(StackId, mlv_trace::corestack::CoreStack)| {
                let frames = stack.frames.iter().map(|f| f.ip).collect();
                event(Body::Stack { id: *id, frames, cut: stack.cut.is_some() })
            };
            if out.send(Message::Events(stacks.iter().map(frames).collect())).is_err() {
                return;
            }
        }
        // It is in one of those files, and shown with the first names.
        if is_crashed && let Some(words) = last_words(core) {
            let _ = said.set(words);
        }
        if !name_stacks(&stacks, &mut names, out) || !say(&mut names) {
            return;
        }
        all.append(&mut stacks);
    }
    // The names that debug files have, as those come.
    while names.is_waiting() {
        thread::sleep(FILES_EVERY);
        // Nothing, to learn whether anybody waits for more.
        if out.send(Message::Events(Vec::new())).is_err()
            || names.renews() && !name_stacks(&all, &mut names, out)
            || !say(&mut names)
        {
            return;
        }
    }
}

/// Names the functions of `stacks`. False once nobody takes them any more.
fn name_stacks(
    stacks: &[(StackId, mlv_trace::corestack::CoreStack)],
    names: &mut CoreNames,
    out: &SyncSender<Message>,
) -> bool {
    stacks.chunks(STACKS_AT_ONCE).all(|stacks| {
        let named = stacks.iter().map(|(id, stack)| {
            let names = stack.frames.iter().map(|f| names.name(f)).collect();
            Event::new(MOMENT, Collector::Symbols.source(), Body::StackNames { id: *id, names })
        });
        out.send(Message::Events(named.collect())).is_ok()
    })
}

/// What the interface shows of `core` besides its model.
fn view(core: &CoreFile, path: &Path) -> CoreView {
    let mut reasons = Reasons::default();
    let mappings = core.mappings.iter().map(|m| {
        let text = m.access.to_string();
        CoreMap {
            start: m.vma.start,
            end: m.vma.end,
            bias: m.bias,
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
        sp: t.sp(),
        stack: stack_id(i),
        walked: Arc::default(),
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
        aborted: aborted(core),
        said: Arc::default(),
        more: full_stack(core).or_else(|| bad_jump(core)).into_iter().collect(),
        start: start(core),
        mappings: mappings.collect(),
        omits: !core.lists_every_mapping(),
        known: core.known(),
        threads: threads.collect(),
        registers: &REGISTER_NAMES,
        missing: core.missing.clone(),
        elsewhere: core.files.iter().filter_map(read_from).collect(),
    }
}

/// Where the code of `file` is read from, if that is not its own path.
fn read_from(file: &FileInfo) -> Option<String> {
    let place = file.elsewhere.as_ref().filter(|_| file.on_disk == OnDisk::Same)?;
    Some(format!("{}: {}", file.name.rsplit('/').next().unwrap_or_default(), place.display()))
}

/// The signal, the address it names, and what that means.
fn what_happened(core: &CoreFile) -> String {
    let Some(signal) = &core.signal else {
        return match (core.writer, core.threads.is_empty()) {
            (_, true) => "the core file does not say which signal ended the program".into(),
            (Writer::Gdb, _) => "no signal: gdb stopped the program to write this file".into(),
            _ => "no signal: the program was only stopped to write this file".into(),
        };
    };
    if let Some(ended) = aborted(core) {
        return format!("{ended}: it called abort() (a failed assertion, an uncaught exception, or a damaged heap)");
    }
    let (name, did) = (signal.name(), what_it_did(core));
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
        Cause::Sent { .. } if signal.from_itself(core.pid) => format!("{name} {did}. The program sent it to itself"),
        // Its sender is in no process the program could have named.
        Cause::Sent { pid: 0, .. } => format!("{name} {did}. It came from outside the program's container"),
        Cause::Sent { pid, uid, how } => format!("{name} {did}: process {pid} of user {uid} sent it {how}"),
        Cause::Seccomp { call } => format!("{name} {did}, because a seccomp filter blocked its system call {call}"),
        Cause::NotSaid => format!("{name} {did}. The core file does not say why"),
    }
}

/// What the signal did to the program, as far as the file's writer saw.
fn what_it_did(core: &CoreFile) -> &'static str {
    match core.writer {
        Writer::Gdb => "had stopped the program when gdb wrote this file",
        _ => "ended the program",
    }
}

/// What happened to a program that ended itself with `abort()`, without why.
fn aborted(core: &CoreFile) -> Option<String> {
    let signal = core.signal.as_ref().filter(|s| s.from_itself(core.pid) && s.is_abort())?;
    Some(format!("{} {}", signal.name(), what_it_did(core)))
}

/// Says that the thread with the signal has no stack left, if it could not use
/// memory at its stack pointer, where there is some as long as there is stack.
/// Code run from the stack fails there too, for another reason.
fn full_stack(core: &CoreFile) -> Option<String> {
    let (signal, thread) = (core.signal.as_ref()?, core.threads.first()?);
    let addr = signal.address().filter(|&a| !signal.at_instruction() && a != thread.ip)?;
    (addr.abs_diff(thread.sp()) < 64 << 10)
        .then(|| "this address is at the stack pointer, so the stack is probably full".into())
}

/// Says that the thread with the signal had gone where no code is, if it could
/// not run the very instruction it was at.
fn bad_jump(core: &CoreFile) -> Option<String> {
    let (signal, thread) = (core.signal.as_ref()?, core.threads.first()?);
    (signal.address() == Some(thread.ip) && !signal.at_instruction()).then(|| {
        "there is no code at this address, probably because of a bad function pointer or return address".into()
    })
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
            let what = if addr == thread.ip {
                "the instruction that failed"
            } else {
                "the address that the signal is \
                                                                                      about"
            };
            return Some((addr, what.into()));
        }
        // Where the file can leave mappings out, the signal's code decides.
        Some(addr) if core.lists_every_mapping() || matches!(signal.cause, Cause::At { code: "SEGV_MAPERR", .. }) => {
            format!(": nothing is mapped at {addr:#x}")
        }
        Some(addr) => format!(": the core file lists no mapping at {addr:#x}"),
        None => String::new(),
    };
    let sp = thread.sp();
    if is_mapped(sp) {
        return Some((sp, format!("the stack pointer of the thread{why}")));
    }
    let above = core.mappings.iter().find(|m| m.vma.start > sp).map(|m| &m.vma);
    if let Some(v) = above.filter(|v| v.perms.write && v.start - sp <= NEAR_THE_STACK) {
        return Some((v.start, format!("the last page of the stack{why}")));
    }
    is_mapped(thread.ip).then(|| (thread.ip, format!("the last instruction of the thread{why}")))
}

/// Why contents are not known, in words kept once each: a program can have a
/// million mappings.
#[derive(Default)]
struct Reasons(HashMap<String, Arc<str>>);

impl Reasons {
    fn why_missing(&mut self, core: &CoreFile, m: &CoreMapping) -> Option<Arc<str>> {
        let why = match m.missing? {
            Missing::CutOff => "missing: the file was cut short".to_string(),
            Missing::Lost => "gdb could not read this and wrote zeros".into(),
            Missing::LeftOut => {
                // A program's code can be read from its file, if that is there.
                let file = core.file_info(m.vma.inode).filter(|_| !m.vma.perms.write);
                match file.and_then(|f| f.why_not()) {
                    Some(why) => format!("left out; {why}"),
                    None => "left out of the core file".into(),
                }
            }
        };
        Some(self.0.entry(why).or_insert_with_key(|why| why.as_str().into()).clone())
    }
}

#[cfg(test)]
mod tests {
    use mlv_testkit::corefile::{
        Function, HEAP, Image, PAGE, PROGRAM, STACK, THREADS, add_functions, first_frame, frame, gdb, kernel, program,
        put, siginfo, thread, with_file,
    };

    use super::*;

    /// `image` opened, from a file removed at once.
    fn open(image: &Image) -> CoreFile {
        with_file(&image.bytes(), |path| CoreFile::open(path).unwrap())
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
                "SIGSEGV (11) at 0x555500000020 ended the program: the mapping does not allow this access (SEGV_ACCERR)",
                PROGRAM + 0x20,
            ),
            // The sender's process and user ids lie where an address would.
            (
                (11, 0, 236 | 1000 << 32),
                "SIGSEGV (11) ended the program: process 236 of user 1000 sent it with kill",
                SP,
            ),
            ((3, 0, 0), "SIGQUIT (3) ended the program. It came from outside the program's container", SP),
            (
                (6, -6, 11),
                "SIGABRT (6) ended the program: it called abort() (a failed assertion, an uncaught exception, or a \
                 damaged heap)",
                SP,
            ),
            ((3, -6, 11), "SIGQUIT (3) ended the program. The program sent it to itself", SP),
            (
                (8, 1, CODE),
                "SIGFPE (8) ended the program, at the instruction 0x555500001008: an integer was divided by zero \
                 (FPE_INTDIV)",
                CODE,
            ),
            (
                (11, 0x80, 0),
                "SIGSEGV (11) ended the program: the processor gave no address, which usually means a damaged pointer",
                SP,
            ),
        ];
        for (info, said, at) in cases {
            let core = ended(info, CODE, SP);
            assert_eq!(what_happened(&core), said);
            assert_eq!(aborted(&core).is_some_and(|ended| said.starts_with(&ended)), info.0 == 6, "{said}");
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
        assert_eq!((at, what.contains("the last page of the stack")), (STACK, true), "{what}");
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
        assert!(start(&open(&image)).unwrap().1.contains("the core file lists no mapping at 0x7e0000000000"));
        image.notes.retain(|n| ![1, 0x401, 0x5349_4749].contains(&n.1));
        thread(&mut image, 11, 0, CODE, SP, HEAP);
        let core = open(&image);
        assert_eq!(what_happened(&core), "no signal: gdb stopped the program to write this file");
        assert_eq!((start(&core), full_stack(&core)), (None, None));
    }

    /// Each thread's stack comes as it lies in memory and as the model's, that of
    /// the thread with the signal first, then the names of its functions: here
    /// their addresses, as no file has them.
    #[test]
    fn the_stacks_come_with_the_crashed_threads_first() {
        let function = |i: u32, keeps| Function { start: 0x1000 + 0x100 * i, len: 0x100, keeps, signal: false };
        let mut file = program(1, 0xc3);
        add_functions(&mut file, &[function(0, frame(16)), function(1, first_frame())], true);
        let mut image = kernel(b"/no/such/prog");
        image.loads[0].bytes = file[..PAGE as usize].to_vec();
        image.notes.retain(|n| ![1, 0x401].contains(&n.1));
        let caller = PROGRAM + PAGE + 0x120;
        for (tid, sp) in [(12, SP), (11, SP + 0x100), (13, SP + 0x200)] {
            thread(&mut image, tid, 11, CODE, sp, HEAP);
            put(image.at(sp + 8), 0, &if tid == 13 { 0 } else { caller }.to_le_bytes());
        }
        let core = open(&image);
        let walked: Vec<Arc<OnceLock<CoreStack>>> = core.threads.iter().map(|_| Arc::default()).collect();
        let (tx, rx) = mpsc::sync_channel(100);
        follow_stacks(&core, &walked, &OnceLock::new(), &tx);
        drop(tx);
        let bodies: Vec<Vec<Body>> = rx
            .iter()
            .map(|m| match m {
                Message::Events(events) => events.into_iter().map(|e| e.body).collect(),
                _ => panic!("only events"),
            })
            .collect();
        let stack = |id, frames: &[u64], cut| Body::Stack { id, frames: frames.to_vec(), cut };
        let names = |id, frames: &[u64]| Body::StackNames {
            id,
            names: frames.iter().map(|f| format!("{f:#x}").into()).collect(),
        };
        let expected = [
            vec![stack(1, &[CODE, caller], false)],
            vec![names(1, &[CODE, caller])],
            vec![stack(2, &[CODE, caller], false), stack(3, &[CODE], true)],
            vec![names(2, &[CODE, caller]), names(3, &[CODE])],
        ];
        assert_eq!(bodies, expected);
        let first = walked[0].get().unwrap();
        let frame = |ip, sp, end, returns_at| CoreFrame { ip, sp, end, returns_at, signal: false };
        assert_eq!(first.frames(), [frame(CODE, SP, SP + 16, SP + 8), frame(caller, SP + 16, SP + 24, 0)]);
        assert!(walked[2].get().unwrap().cut().unwrap().contains("the return address is 0"));
    }

    /// What the interface has of a mapping: where its file's own addresses
    /// begin, its permissions, and why contents are not known.
    #[test]
    fn a_mapping_is_described_as_the_file_has_it() {
        let view = view(&ended((11, 1, 0x10), CODE, SP), Path::new("/tmp/core.1"));
        assert_eq!(view.file, "core.1");
        let code = view.mapping(CODE).unwrap();
        assert_eq!((code.bias, code.access()), (PROGRAM, "r-x"));
        let why = "left out; there is no file at its path";
        assert_eq!(code.missing.as_deref(), Some(why));
        assert_eq!(view.mapping(HEAP + 8).unwrap().bias, HEAP);
    }
}
