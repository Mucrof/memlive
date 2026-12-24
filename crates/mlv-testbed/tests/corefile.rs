//! Core files against the programs they are of: what memlive reads from a core
//! file is what it reads from the live program at the same stop, a program that
//! a signal ended says which, where and in which thread, and the threads' call
//! stacks are the ones gdb has.
//!
//! gdb writes the core files (`gcore`, and `generate-core-file` once its
//! program has crashed), and the kernel too where it is set to write them as
//! files: many systems hand them to a program of their own instead. Needs gdb
//! and a compiler; without them the tests say they skip and pass.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mlv_core::event::{Body, Event, Source};
use mlv_core::leaks::KnownHeap;
use mlv_core::leaks::keepers::Keepers;
use mlv_core::memory::MemoryReader;
use mlv_core::pointers::{Holder, PointerHit, PointerScanner};
use mlv_core::symbols::{MappedFile, SymbolFinder, bare_name};
use mlv_core::walk::{HeapWalk, WalkBound};
use mlv_core::{FrameName, Model};
use mlv_proc::corefile::{Cause, CoreFile, CoreMapping, Missing, OnDisk, Writer};
use mlv_proc::heapwalk;
use mlv_proc::mapped::{self, Mapping};
use mlv_proc::memory::ProcessMemory;
use mlv_proc::pointers::ProcessPointers;
use mlv_proc::stop::Stopped;
use mlv_testkit::elf::with_sections;
use mlv_testkit::{Need, built, skip, skip_part};
use mlv_trace::corestack::{CoreNames, CoreUnwinder, FrameKind};
use mlv_trace::inspect::ElfSymbols;
use mlv_trace::lastwords::last_words;

/// A directory of the test's own, removed with what is in it.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-core-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("making a directory");
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).expect("an address")
}

/// Lets any process of the user's trace the program about to run: gdb is no
/// parent of it, which Yama asks for. Called between fork and exec.
fn let_any_trace() -> std::io::Result<()> {
    // SAFETY: a plain system call.
    unsafe { libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0) };
    Ok(())
}

/// Makes `madvise(MADV_GUARD_INSTALL)` fail in the program about to run, as on
/// a kernel without it. glibc then gives each thread's stack a mapping of its
/// own below a guard mapping, which gdb can read: with guard pages in place,
/// several stacks are one mapping, of which gdb reads nothing. Called between
/// fork and exec.
fn without_guards_in_place() -> std::io::Result<()> {
    const MADV_GUARD_INSTALL: u32 = 102;
    const ARGUMENT_2: u32 = 32;
    let load = |at: u32| libc::sock_filter { code: 0x20, jt: 0, jf: 0, k: at };
    let unless = |value: u32, skip: u8| libc::sock_filter { code: 0x15, jt: 0, jf: skip, k: value };
    let answer = |what: u32| libc::sock_filter { code: 0x06, jt: 0, jf: 0, k: what };
    let filter = [
        load(0),
        unless(libc::SYS_madvise as u32, 3),
        load(ARGUMENT_2),
        unless(MADV_GUARD_INSTALL, 1),
        answer(libc::SECCOMP_RET_ERRNO | libc::EINVAL as u32),
        answer(libc::SECCOMP_RET_ALLOW),
    ];
    let program = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr().cast_mut() };
    // SAFETY: plain system calls; the filter lives until they return.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// heap-workers at its first quiet point, every thread stopped, with the blocks
/// it says it holds. It stays so: what is read of it later is what its core
/// file has.
struct Held {
    child: Reap,
    _stdin: std::process::ChildStdin,
    blocks: BTreeMap<u64, u64>,
}

impl Held {
    fn start(program: &str, setup: fn() -> std::io::Result<()>) -> Held {
        let mut command = Command::new(program);
        command.env("MLV_HEAP_BLOCKS", "1").stdin(Stdio::piped()).stdout(Stdio::piped());
        // SAFETY: what runs between fork and exec makes system calls only.
        unsafe { command.pre_exec(move || let_any_trace().and_then(|()| setup())) };
        let mut child = Reap(command.spawn().expect("starting heap-workers"));
        let mut stdin = child.0.stdin.take().expect("piped");
        let mut lines = BufReader::new(child.0.stdout.take().expect("piped")).lines();
        let mut line = || lines.next().expect("heap-workers stopped talking").expect("reading what it says");
        assert!(line().starts_with("early "));
        writeln!(stdin, "go").expect("telling it to go on");
        let mut blocks = BTreeMap::new();
        loop {
            let line = line();
            let f: Vec<&str> = line.split_whitespace().collect();
            match f.as_slice() {
                ["block", addr, size] => {
                    blocks.insert(hex(addr), size.parse().expect("a size"));
                }
                ["quiet", "1"] => break,
                _ => {}
            }
        }
        let held = Held { child, _stdin: stdin, blocks };
        // SAFETY: a plain system call on the test's own child.
        unsafe { libc::kill(held.pid() as i32, libc::SIGSTOP) };
        let deadline = Instant::now() + Duration::from_secs(20);
        while !held.is_stopped() {
            assert!(Instant::now() < deadline, "its threads did not stop");
            std::thread::sleep(Duration::from_millis(2));
        }
        held
    }

    fn pid(&self) -> u32 {
        self.child.0.id()
    }

    /// Whether every thread is stopped.
    fn is_stopped(&self) -> bool {
        let threads = std::fs::read_dir(format!("/proc/{}/task", self.pid())).expect("its threads");
        threads.flatten().all(|t| {
            let stat = std::fs::read_to_string(t.path().join("stat")).unwrap_or_default();
            stat.rsplit_once(") ").is_some_and(|(_, rest)| rest.starts_with('T'))
        })
    }

    fn maps(&self) -> Vec<Mapping> {
        mapped::read(self.pid()).expect("its mappings")
    }
}

fn run(command: &mut Command) -> Option<Output> {
    command.stdin(Stdio::null()).output().ok()
}

/// The core file `gcore` writes of the program; `None` once the test skipped
/// for want of it.
fn gcore(pid: u32, dir: &Dir) -> Option<PathBuf> {
    let prefix = dir.0.join("core");
    let Some(out) = run(Command::new("gcore").arg("-o").arg(&prefix).arg(pid.to_string())) else {
        skip(Need::Gdb, "gcore writes the core file of a running program");
        return None;
    };
    let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if said.contains("ptrace: Operation not permitted") {
        skip(Need::Ptrace, "gcore may not trace the program");
        return None;
    }
    let file = dir.0.join(format!("core.{pid}"));
    assert!(file.exists(), "gcore wrote no core file:\n{said}");
    Some(file)
}

/// Prints the call stacks of all threads as gdb has them, from the innermost
/// frame out: "gdb-thread TID", then "gdb-frame INSTRUCTION STACK-POINTER KIND
/// NAME" for each frame, then "gdb-end WHY". A function that was inlined, or
/// that jumped to another at its end, has no frame of its own: gdb works those
/// out from the debug information.
const FRAMES_OF_GDB: &str = r#"
import gdb
KINDS = {gdb.NORMAL_FRAME: "normal", gdb.SIGTRAMP_FRAME: "signal"}
for thread in gdb.selected_inferior().threads():
    thread.switch()
    print("gdb-thread", thread.ptid[1] or thread.ptid[0])
    frame = gdb.newest_frame()
    while frame is not None:
        if frame.type() in KINDS:
            sp = int(frame.read_register("sp")) & (1 << 64) - 1
            print("gdb-frame %#x %#x %s %s" % (frame.pc(), sp, KINDS[frame.type()], frame.name()))
        reason, frame = frame.unwind_stop_reason(), frame.older()
    print("gdb-end", gdb.frame_stop_reason_string(reason))
"#;

/// Settings with which gdb follows a stack to its end.
const WHOLE_STACKS: [&str; 4] = [
    "set debuginfod enabled off",
    "set backtrace past-main on",
    "set backtrace past-entry on",
    "set backtrace limit 0",
];

/// gdb, with no settings of the user's, to print stacks among what `commands`
/// do: "stacks" among them stands for that.
fn gdb(dir: &Dir, commands: &[&str]) -> Command {
    let script = dir.0.join("frames.py");
    std::fs::write(&script, FRAMES_OF_GDB).expect("writing gdb's script");
    let stacks = format!("source {}", script.display());
    let mut command = Command::new("gdb");
    command.args(["-batch", "-nx"]);
    for of in WHOLE_STACKS.iter().chain(commands) {
        command.arg("-ex").arg(if *of == "stacks" { &stacks } else { *of });
    }
    command
}

/// A frame as gdb printed it: its instruction, its stack pointer, whether it is
/// the kernel's for a signal, and its function's name.
#[derive(Debug, PartialEq, Eq)]
struct GdbFrame(u64, u64, bool, String);

/// The stacks gdb printed, by thread, each with why it ended.
fn stacks_of_gdb(output: &[u8]) -> BTreeMap<u32, (Vec<GdbFrame>, String)> {
    let mut stacks = BTreeMap::new();
    let mut thread = 0;
    for line in String::from_utf8_lossy(output).lines() {
        match line.split_once(' ').unwrap_or_default() {
            ("gdb-thread", tid) => {
                thread = tid.parse().expect("a thread id");
                stacks.insert(thread, (Vec::new(), String::new()));
            }
            ("gdb-frame", of) => {
                let f: Vec<&str> = of.splitn(4, ' ').collect();
                let frame = GdbFrame(hex(f[0]), hex(f[1]), f[2] == "signal", f[3].to_string());
                stacks.get_mut(&thread).expect("its thread").0.push(frame);
            }
            ("gdb-end", why) => stacks.get_mut(&thread).expect("its thread").1 = why.to_string(),
            _ => {}
        }
    }
    stacks
}

/// Whether `theirs` is gdb's name for what memlive calls `ours`. The debug
/// information of a function that no other file sees names it without what it
/// is part of, which gdb adds.
fn is_named(theirs: &str, ours: &str) -> bool {
    let (theirs, ours) = (bare_name(theirs), bare_name(ours));
    theirs == ours || theirs.ends_with(&format!("::{ours}"))
}

/// Checks the call stacks of the core file's threads against gdb's: the same
/// instructions and stack pointers, frame by frame, to each thread's first
/// function, and the same functions of the program.
fn same_stacks(core: &CoreFile, gdb: &BTreeMap<u32, (Vec<GdbFrame>, String)>, what: &str) {
    assert_eq!(gdb.len(), core.threads.len(), "{what}: gdb lists the threads {:?}", gdb.keys());
    let (mut unwinder, mut names) = (CoreUnwinder::new(core), CoreNames::new(core));
    for t in &core.threads {
        let (theirs, end) = &gdb[&t.tid];
        let stack = unwinder.walk(t);
        let ours: Vec<GdbFrame> = stack
            .frames
            .iter()
            .zip(theirs.iter().map(Some).chain(std::iter::repeat(None)))
            .map(|(f, their)| {
                // gdb writes parameters and lambdas its own way, and the
                // functions of other files go by several names.
                let own = core.mapping(f.code()).is_some_and(|m| m.vma.name == core.program);
                let name = names.name(f).function().to_string();
                let name = match their {
                    Some(their) if !own || is_named(&their.3, &name) => their.3.clone(),
                    _ => name,
                };
                GdbFrame(f.ip, f.sp, f.kind == FrameKind::Signal, name)
            })
            .collect();
        assert_eq!(&ours, theirs, "{what}, thread {}: ours ends with {:?}", t.tid, stack.cut);
        assert_eq!((stack.cut, end.as_str()), (None, "outermost"), "{what}, thread {}", t.tid);
    }
}

/// Checks the mappings of a core file against `/proc/PID/maps` at the same
/// stop: as many, at the same places, of the same files at the same offsets,
/// with the names the kernel gives some, and every permission the file tells.
/// gdb leaves the kernel's own out, which the core file then says it can do.
fn same_mappings(core: &CoreFile, live: &[Mapping]) {
    let live: Vec<&Mapping> =
        live.iter().filter(|l| core.lists_every_mapping() || !l.path.starts_with(b"[vvar")).collect();
    let shown = |m: &CoreMapping| {
        let v = &m.vma;
        format!("{:x}-{:x} {} {:x} {}", v.start, v.end, m.access, v.offset, v.name.as_deref().unwrap_or_default())
    };
    let core_maps: Vec<String> = core.mappings.iter().map(shown).collect();
    assert_eq!(core.mappings.len(), live.len(), "{core_maps:#?}\n{live:#?}");
    for (m, l) in core.mappings.iter().zip(live) {
        let v = &m.vma;
        let at = format!("{}, live {l:?}", shown(m));
        assert_eq!((v.start, v.end), (l.start, l.end), "{at}");
        // Of a file on an overlay file system, the kernel notes the path in the
        // layer that has it: the same path, or the end of it.
        let (name, live) = (v.name.as_deref().unwrap_or_default().trim_end_matches(" (deleted)"), l.name());
        assert!(name == live || core.writer == Writer::Kernel && l.is_file() && live.ends_with(name), "{at}");
        assert_eq!(name.is_empty(), live.is_empty(), "{at}");
        assert_eq!(if l.is_file() { v.offset } else { 0 }, if l.is_file() { l.offset } else { 0 }, "{at}");
        let told = [m.access.read, m.access.write, m.access.exec];
        for (told, letter) in told.into_iter().zip(&l.perms[..3]) {
            assert!(told.is_none_or(|told| told == (*letter != b'-')), "{at}");
        }
    }
}

/// Compares every byte of the program's memory that the core file says it knows
/// with the live program's, whose mappings are `maps`, and returns how many
/// there were. Memory the live program cannot read itself is passed over.
fn same_bytes(core: &CoreFile, live: &ProcessMemory, maps: &[Mapping]) -> u64 {
    let readable = |at: u64| maps.iter().any(|m| m.contains(at) && m.perms[0] == b'r');
    let memory = core.memory();
    let (mut a, mut b) = (vec![0u8; 1 << 16], vec![0u8; 1 << 16]);
    let mut compared = 0;
    for (start, end) in core.known() {
        let mut at = start;
        while at < end {
            let of = core.mapping(at).expect("what is known is mapped");
            let n = a.len().min((end.min(of.vma.end) - at) as usize);
            assert_eq!(memory.read(at, &mut a[..n]), Ok(n), "reading what is known at {at:#x}");
            if readable(at) {
                assert_eq!(live.read(at, &mut b[..n]), Ok(n), "reading the program at {at:#x}");
                let differs = (0..n).find(|&i| a[i] != b[i]).map(|i| format!("{:#x}", at + i as u64));
                assert_eq!(differs, None, "in {:?}", of.vma);
                compared += n as u64;
            }
            at += n as u64;
        }
    }
    compared
}

fn walk(core: &CoreFile) -> HeapWalk {
    let glibc = core.glibc.as_ref().expect("a glibc the walker knows");
    heapwalk::walk_for_good(&core.memory(), &core.vmas(), &core.threads, glibc, u64::MAX).expect("walking the heap")
}

/// The blocks in use, as the pointer scans take them.
fn blocks(walk: &HeapWalk) -> Vec<(u64, u64)> {
    let in_use = walk.chunks.iter().filter(|c| !c.state.is_free());
    in_use.map(|c| (c.block(), c.block() + c.usable())).collect()
}

/// A core file's frames have the names, files and lines of the program's debug
/// file where the program itself was stripped: here a stripped copy of it, in a
/// directory given for `--files`, comes before the one that ran.
#[test]
fn a_debug_file_names_the_frames_of_a_stripped_program() {
    let Some(program) = built!("MLV_HEAP_WORKERS") else { return };
    let Some(stripped) = built!("MLV_HEAP_WORKERS_STRIPPED") else { return };
    let (dir, other) = (Dir::new("stripped"), Dir::new("stripped-files"));
    let held = Held::start(program, without_guards_in_place);
    let Some(file) = gcore(held.pid(), &dir) else { return };
    // Its own directory is searched too, and has nothing but the core file.
    let names = |named: &[PathBuf]| -> Vec<FrameName> {
        let core = CoreFile::open_with(&file, named).expect("opening the core file");
        let (mut unwinder, mut names) = (CoreUnwinder::new(&core), CoreNames::new(&core));
        let mut out = Vec::new();
        for frame in core.threads.iter().flat_map(|t| unwinder.walk(t).frames) {
            let own = core.mapping(frame.code()).is_some_and(|m| m.vma.name == core.program);
            out.extend(own.then(|| names.name(&frame)));
        }
        assert!(names.said().is_empty());
        out
    };
    let before = names(&[]);
    assert!(before.iter().any(|n| n.lines().iter().any(|l| l.file.is_some() && l.line > 0)), "{before:?}");
    // Without its link, which leads to the debug file where the build left it.
    let copy = with_sections(&std::fs::read(stripped).unwrap(), &[(".gnu_debuglink", None)]);
    std::fs::write(other.0.join("heap-workers"), copy).unwrap();
    let named = [other.0.clone()];
    assert!(names(&named).iter().all(|n| n.function().starts_with("0x") || n.lines()[0].file.is_none()));
    std::fs::copy(format!("{stripped}.debug"), other.0.join("heap-workers.debug")).unwrap();
    assert_eq!(names(&named), before);
}

/// The core file gcore writes of heap-workers says what the stopped program
/// says: the same mappings as `/proc/PID/maps`, the same bytes wherever it
/// knows them, the same threads, registers and call stacks, the same chunks in a
/// walk of the heap, the same blocks and what keeps them in a leak scan, and the
/// same pointers to a block.
#[test]
fn a_core_file_says_what_the_live_program_says() {
    let Some(program) = built!("MLV_HEAP_WORKERS") else { return };
    let dir = Dir::new("same");
    let held = Held::start(program, without_guards_in_place);
    let pid = held.pid();
    let maps = held.maps();
    let Some(file) = gcore(pid, &dir) else { return };
    let stacks = run(gdb(&dir, &["stacks"]).arg("-p").arg(pid.to_string())).expect("gdb, as gcore ran");
    assert!(held.is_stopped() && held.maps() == maps, "the program ran on");
    let core = CoreFile::open(&file).expect("opening the core file");
    same_stacks(&core, &stacks_of_gdb(&stacks.stdout), "heap-workers");

    assert_eq!((core.writer, core.pid, &*core.name), (Writer::Gdb, pid, "heap-workers"));
    assert!(core.signal.is_none(), "{:?}", core.signal);
    assert!(core.missing.is_empty(), "{:?}", core.missing);
    same_mappings(&core, &maps);
    // All that can be read is known but what the kernel keeps for itself and
    // data files, of which this program maps none.
    let can_be_read = |m: &CoreMapping| maps.iter().any(|live| live.start == m.vma.start && live.perms[0] == b'r');
    let unknown: Vec<&str> = core
        .mappings
        .iter()
        .filter(|m| m.missing.is_some() && can_be_read(m))
        .map(|m| m.vma.name.as_deref().unwrap_or("anonymous"))
        .collect();
    assert!(unknown.iter().all(|name| name.starts_with("[v")), "{unknown:?}");
    assert!(core.files.iter().all(|f| f.on_disk == OnDisk::Same), "{:?}", core.files);
    let compared = same_bytes(&core, &ProcessMemory::new(pid), &maps);
    let readable = maps.iter().filter(|m| m.perms[0] == b'r' && !m.path.starts_with(b"[vvar"));
    assert_eq!(compared, readable.map(|m| m.end - m.start).sum::<u64>(), "every byte was compared");

    let stopped = Stopped::all(pid, Duration::from_secs(10)).expect("stopping the program");
    let registers = |threads: &[mlv_proc::stop::StoppedThread]| -> BTreeMap<u32, (u64, u64, Vec<u64>)> {
        threads.iter().map(|t| (t.tid, (t.ip, t.tp, t.regs.to_vec()))).collect()
    };
    assert_eq!(registers(&core.threads), registers(stopped.threads()));
    drop(stopped);

    let (_, live) = heapwalk::walk_process(pid, WalkBound::Whole, mlv_proc::clock::monotonic_ns).expect("a live walk");
    let walked = walk(&core);
    assert!(live.skipped.is_empty() && walked.skipped.is_empty(), "{:?} {:?}", live.skipped, walked.skipped);
    assert_eq!(walked.chunks, live.chunks);
    assert_eq!(walked.regions, live.regions);
    // The arenas are the same too, but for how much of what could be given
    // back is in RAM, which no core file says.
    let mut arenas = live.arenas;
    for arena in &mut arenas {
        arena.trim_known = false;
        arena.trim.iter_mut().for_each(|range| range.resident = 0);
    }
    assert_eq!(walked.arenas, arenas);
    let in_use = blocks(&walked);
    for (&addr, &size) in &held.blocks {
        assert!(in_use.contains(&(addr, addr + size)), "{addr:#x} of {size} bytes, which the program holds");
    }

    let core = Arc::new(core);
    let symbols = Arc::new(ElfSymbols::of_core(core.clone()));
    let mut model = Model::default();
    core.mappings.iter().for_each(|m| model.apply(Event::new(1, Source::ProcPoll, Body::map(m.vma.clone()))));
    let files: Vec<MappedFile> = model.vmas().filter_map(MappedFile::of).collect();
    let main = symbols.find("main", &files).found[0].addr;
    let of_its_file = MappedFile::of(model.vma_at(main).unwrap()).unwrap();
    let names = symbols.names(&of_its_file, 0).unwrap().expect("the names of the program");
    let there = names.thing_around(&names.loaded_at(&model, main).unwrap(), main, main + 1);
    assert_eq!(there.map(|thing| (names.name(&thing), thing.start)), Some(("main".to_string(), main)));

    let of_core = core.pointers().with_names(symbols);
    let of_live = ProcessPointers::new(pid).with_names(Arc::new(ElfSymbols::of_process(pid)));
    let heap = KnownHeap::from(in_use.clone());
    let (a, b) = (of_core.reachability(&heap, None).unwrap(), of_live.reachability(&heap, None).unwrap());
    assert_eq!((&a.unreachable, a.blocks, a.reachable), (&b.unreachable, b.blocks, b.reachable));
    assert_eq!(a.keepers.kept, b.keepers.kept, "what keeps the blocks");
    assert_eq!(a.texts, b.texts, "the text in those that leaked");
    let way = |keepers: &Keepers, at| (keepers.of(at).map(|by| by.to_vec()), keepers.chain(at));
    in_use.iter().for_each(|&(at, _)| assert_eq!(way(&a.keepers, at), way(&b.keepers, at), "the way to {at:#x}"));
    let pointers = |scanner: &dyn PointerScanner, (start, end): (u64, u64)| {
        let mut hits: Vec<PointerHit> = scanner.who_points(start, end, 10_000).expect("a scan").hits;
        hits.sort_by_key(|h| format!("{h:?}"));
        hits
    };
    let mut found = 0;
    for block in in_use.iter().step_by(in_use.len() / 20) {
        let (a, b) = (pointers(&of_core, *block), pointers(&of_live, *block));
        assert_eq!(a, b, "who points at {block:x?}");
        found += a.len();
    }
    // A thread's stack is pointed at from registers, too.
    let sp = core.threads[0].sp();
    let (a, b) = (pointers(&of_core, (sp, sp + 4096)), pointers(&of_live, (sp, sp + 4096)));
    assert!(a.iter().any(|h| matches!(h.holder, Holder::Register { .. })), "{a:x?}");
    assert_eq!(a, b);
    assert!(found > 0, "some block is pointed at");
}

/// With guard pages in place, gdb leaves zeros for the stacks of all threads but
/// the first. What memlive says it knows is still what the program has, and the
/// stacks are named as missing.
#[test]
fn stacks_gdb_could_not_read_are_no_zeros() {
    let Some(program) = built!("MLV_HEAP_WORKERS") else { return };
    let dir = Dir::new("lost");
    let held = Held::start(program, || Ok(()));
    let maps = held.maps();
    let Some(file) = gcore(held.pid(), &dir) else { return };
    let core = CoreFile::open(&file).expect("opening the core file");
    same_mappings(&core, &maps);
    same_bytes(&core, &ProcessMemory::new(held.pid()), &maps);
    let lost: Vec<&CoreMapping> = core.mappings.iter().filter(|m| m.missing == Some(Missing::Lost)).collect();
    if lost.is_empty() {
        return skip_part(
            Need::Platform,
            "gdb read every stack: their guard pages are mappings of their own (glibc before 2.42, or Linux before 6.13)",
        );
    }
    // The function a thread is in, and on 64-bit ARM its caller, whose address
    // is in a register.
    let known = if cfg!(target_arch = "aarch64") { 2 } else { 1 };
    // Every thread's stack but the main one's.
    for t in core.threads.iter().filter(|t| t.tid != core.pid) {
        let at = core.mapping(t.sp()).expect("a stack");
        assert_eq!(at.missing, Some(Missing::Lost), "{at:?}");
        assert!(core.memory().read(t.sp(), &mut [0; 8]).is_err(), "what is lost cannot be read");
        let stack = CoreUnwinder::new(&core).walk(t);
        let cut = stack.cut.expect("nothing is known of its callers");
        assert!(
            (1..=known).contains(&stack.frames.len()) && cut.contains("gdb could not read it"),
            "{cut}: {:?}",
            stack.frames
        );
    }
    assert!(core.missing.iter().any(|m| m.contains("the stacks of 4 threads")), "{:?}", core.missing);
    // The blocks are in arenas, which gdb reads: the walk finds them all.
    let in_use = blocks(&walk(&core));
    for (&addr, &size) in &held.blocks {
        assert!(in_use.contains(&(addr, addr + size)), "{addr:#x} of {size} bytes, which the program holds");
    }
}

/// What the program said before it crashed.
#[derive(Default)]
struct Said {
    thread: u32,
    blocks: Vec<(u64, u64)>,
    word: (u64, u64),
    constant: u64,
    maps: Vec<Mapping>,
}

fn said(output: &[u8]) -> Said {
    let mut said = Said::default();
    let mut maps = Vec::new();
    for line in output.split(|&b| b == b'\n') {
        if let Some(map) = line.strip_prefix(b"map ") {
            maps.extend_from_slice(map);
            maps.push(b'\n');
            continue;
        }
        let line = String::from_utf8_lossy(line);
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            ["thread", tid] => said.thread = tid.parse().expect("a thread id"),
            ["block", addr, size] => said.blocks.push((hex(addr), size.parse().expect("a size"))),
            ["word", addr, value] => said.word = (hex(addr), hex(value)),
            ["at", addr] => said.constant = hex(addr),
            _ => {}
        }
    }
    said.maps = mapped::parse(&maps);
    said
}

/// Opens the core file of the program that ended as `kind` and checks that it
/// says what the program said, how it ended, and what gdb, whose output has it,
/// says of its call stacks.
fn check_crash(file: &Path, kind: &str, writer: Writer, said: &Said, gdb: Option<&[u8]>) {
    let core = CoreFile::open(file).unwrap_or_else(|e| panic!("{kind}: {e:#}"));
    assert_eq!(core.writer, writer);
    assert_eq!(&*core.name, "crashes");
    let first = &core.threads[0];
    assert_eq!((first.tid, core.threads.len()), (said.thread, 2), "{kind}: the thread with the signal comes first");
    let signal = core.signal.as_ref().unwrap_or_else(|| panic!("{kind}: no signal"));
    let (number, address) = match kind {
        "null" => (libc::SIGSEGV, Some(0x10)),
        "constant" => (libc::SIGSEGV, Some(said.constant)),
        "jump" => (libc::SIGSEGV, Some(0x1234)),
        "stack" => (libc::SIGSEGV, signal.address()),
        "wild" => (libc::SIGSEGV, None),
        "abort" | "handler" | "assert" | "free" => (libc::SIGABRT, None),
        _ => unreachable!(),
    };
    assert_eq!((signal.number, signal.address()), (number, address), "{kind}: {signal:?}");
    match kind {
        "constant" => assert!(matches!(signal.cause, Cause::At { code: "SEGV_ACCERR", .. }), "{signal:?}"),
        "stack" => {
            let at = signal.address().expect("the address past the stack's end");
            assert!(at.abs_diff(first.sp()) < 64 << 10, "{at:#x} is not at the stack pointer {:#x}", first.sp());
        }
        "jump" => assert_eq!(first.ip, 0x1234),
        "abort" | "handler" | "assert" | "free" => assert!(signal.from_itself(core.pid), "{signal:?}"),
        _ => {}
    }
    let glibc_said = last_words(&core);
    let words = match kind {
        "assert" => ": end: Assertion `none != NULL' failed.",
        "free" => "double free detected",
        _ => "",
    };
    assert_eq!(glibc_said.is_some(), !words.is_empty(), "{kind}: {glibc_said:?}");
    assert!(glibc_said.as_deref().is_none_or(|said| said.contains(words)), "{kind}: {glibc_said:?}");
    // glibc maps memory for what it says, after the program listed its own.
    if glibc_said.is_none() {
        same_mappings(&core, &said.maps);
    }
    // The variable on its stack, unless gdb could not read the stack.
    let mut word = [0; 8];
    match core.memory().read(said.word.0, &mut word) {
        Ok(n) => assert_eq!((n, u64::from_le_bytes(word)), (8, said.word.1), "{kind}"),
        Err(_) => {
            let of = core.mapping(said.word.0).expect("a stack");
            assert!(writer == Writer::Gdb && of.missing == Some(Missing::Lost), "{kind}: {of:?}");
        }
    }
    let in_use = blocks(&walk(&core));
    assert_eq!(said.blocks.len(), 100);
    for &(addr, size) in &said.blocks {
        assert!(in_use.contains(&(addr, addr + size)), "{kind}: {addr:#x} of {size} bytes, which the program holds");
    }
    if let Some(output) = gdb {
        same_stacks(&core, &stacks_of_gdb(output), kind);
    }
    // The program's own code, from its file: the same build is there.
    let code = core.mappings.iter().find(|m| m.vma.perms.exec && m.vma.name == core.program).expect("its code");
    assert_eq!(code.from_file + code.held, code.vma.end - code.vma.start, "{code:?}");
}

/// The ways crashes ends here. Only on x86-64 does the processor give no
/// address for one that no program can have.
fn kinds() -> &'static [&'static str] {
    if cfg!(target_arch = "x86_64") {
        &["null", "constant", "stack", "jump", "abort", "handler", "assert", "free", "wild"]
    } else {
        &["null", "constant", "stack", "jump", "abort", "handler", "assert", "free"]
    }
}

/// A core file gdb writes of a program that has crashed under it says which
/// signal it was, at what address and in which thread, and how each thread came
/// to be where it was.
#[test]
fn a_crash_under_gdb_says_its_signal_address_and_thread() {
    let Some(program) = built!("MLV_CRASHES") else { return };
    let dir = Dir::new("gdb");
    for kind in kinds() {
        let file = dir.0.join(format!("core-{kind}"));
        let write = format!("generate-core-file {}", file.display());
        // gdb stops the program at the first signal, where its handler is the
        // one that ends it.
        let handled = if *kind == "handler" { "handle SIGSEGV nostop noprint pass" } else { "handle SIGSEGV stop" };
        let mut command = gdb(&dir, &[handled, "run", "stacks", &write]);
        // SAFETY: what runs between fork and exec makes system calls only.
        unsafe { command.pre_exec(without_guards_in_place) };
        let Some(out) = run(command.arg("--args").arg(program).arg(kind)) else {
            return skip(Need::Gdb, "gdb runs the program and writes its core file");
        };
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        if text.contains("ptrace: Operation not permitted") {
            return skip(Need::Ptrace, "gdb may not trace the program it starts");
        }
        assert!(file.exists(), "gdb wrote no core file:\n{text}");
        check_crash(&file, kind, Writer::Gdb, &said(&out.stdout), Some(&out.stdout));
        std::fs::remove_file(&file).expect("removing it");
    }
}

/// The same of the core files the kernel writes, where it writes files.
#[test]
fn a_crash_the_kernel_wrote_says_its_signal_address_and_thread() {
    let Some(program) = built!("MLV_CRASHES") else { return };
    let pattern = std::fs::read_to_string("/proc/sys/kernel/core_pattern").unwrap_or_default();
    if pattern.starts_with(['|', '@', '/']) || pattern.trim().is_empty() {
        return skip(
            Need::Platform,
            format!(
                "the kernel writes no core files into the directory of a program (core_pattern: {})",
                pattern.trim()
            ),
        );
    }
    for kind in kinds() {
        let dir = Dir::new(&format!("kernel-{kind}"));
        let mut command = Command::new(program);
        command.arg(kind).current_dir(&dir.0);
        // SAFETY: what runs between fork and exec makes a system call only.
        unsafe {
            command.pre_exec(|| {
                let unlimited = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
                match libc::setrlimit(libc::RLIMIT_CORE, &unlimited) {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                }
            })
        };
        let out = match run(&mut command) {
            Some(out) => out,
            None => return skip(Need::Platform, "core files are limited to a size (ulimit -H -c)"),
        };
        assert!(out.status.core_dumped(), "{kind}: {:?}", out.status);
        let files: Vec<PathBuf> =
            std::fs::read_dir(&dir.0).expect("its directory").flatten().map(|f| f.path()).collect();
        let [file] = files.as_slice() else { panic!("{kind}: {files:?}") };
        assert!(file.file_name().is_some_and(|n| !n.as_bytes().is_empty() && n != OsStr::new("crashes")));
        let open = format!("core-file {}", file.display());
        let gdb = run(&mut gdb(&Dir::new(&format!("stacks-{kind}")), &[&open, "stacks"])).map(|out| out.stdout);
        if gdb.is_none() {
            skip_part(Need::Gdb, "its call stacks are compared with gdb's");
        }
        check_crash(file, kind, Writer::Kernel, &said(&out.stdout), gdb.as_deref());
    }
}
