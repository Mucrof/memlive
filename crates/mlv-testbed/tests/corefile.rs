//! Core files against the programs they are of: what memlive reads from a core
//! file is what it reads from the live program at the same stop, and a program
//! that a signal ended says which, where and in which thread.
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
use std::time::{Duration, Instant};

use mlv_core::memory::MemoryReader;
use mlv_core::pointers::{Holder, PointerHit, PointerScanner};
use mlv_core::walk::{HeapWalk, WalkBound};
use mlv_proc::corefile::{Cause, CoreFile, CoreMapping, Missing, OnDisk, Writer};
use mlv_proc::heapwalk;
use mlv_proc::mapped::{self, Mapping};
use mlv_proc::memory::ProcessMemory;
use mlv_proc::pointers::ProcessPointers;
use mlv_proc::stop::Stopped;
use mlv_testkit::{Need, built, skip, skip_part};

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

/// The core file gcore writes of heap-workers says what the stopped program
/// says: the same mappings as `/proc/PID/maps`, the same bytes wherever it
/// knows them, the same threads and registers, the same chunks in a walk of the
/// heap, the same blocks in a leak scan, and the same pointers to a block.
#[test]
fn a_core_file_says_what_the_live_program_says() {
    let Some(program) = built!("MLV_HEAP_WORKERS") else { return };
    let dir = Dir::new("same");
    let held = Held::start(program, without_guards_in_place);
    let pid = held.pid();
    let maps = held.maps();
    let Some(file) = gcore(pid, &dir) else { return };
    assert!(held.is_stopped() && held.maps() == maps, "the program ran on");
    let core = CoreFile::open(&file).expect("opening the core file");

    assert_eq!((core.writer, core.pid, &*core.name), (Writer::Gdb, pid, "heap-workers"));
    assert!(core.signal.is_none(), "{:?}", core.signal);
    assert!(core.missing.is_empty(), "{:?}", core.missing);
    same_mappings(&core, &maps);
    // All of it is known but what the kernel keeps for itself and data files,
    // of which this program maps none.
    let unknown: Vec<&str> = core
        .mappings
        .iter()
        .filter(|m| m.missing.is_some())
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

    let (of_core, of_live) = (core.pointers(), ProcessPointers::new(pid));
    let (a, b) = (of_core.reachability(&in_use).unwrap(), of_live.reachability(&in_use).unwrap());
    assert_eq!((&a.unreachable, a.blocks, a.reachable), (&b.unreachable, b.blocks, b.reachable));
    let pointers = |scanner: &dyn PointerScanner, (start, end): (u64, u64)| {
        let mut hits: Vec<PointerHit> = scanner.who_points(start, end, 10_000).expect("a scan");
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
    // Every thread's stack but the main one's.
    for t in core.threads.iter().filter(|t| t.tid != core.pid) {
        let at = core.mapping(t.sp()).expect("a stack");
        assert_eq!(at.missing, Some(Missing::Lost), "{at:?}");
        assert!(core.memory().read(t.sp(), &mut [0; 8]).is_err(), "what is lost cannot be read");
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
/// says what the program said, and how it ended.
fn check_crash(file: &Path, kind: &str, writer: Writer, said: &Said) {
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
        "abort" => (libc::SIGABRT, None),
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
        "abort" => assert!(signal.from_itself(core.pid), "{signal:?}"),
        _ => {}
    }
    same_mappings(&core, &said.maps);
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
    // The program's own code, from its file: the same build is there.
    let code = core.mappings.iter().find(|m| m.vma.perms.exec && m.vma.name == core.program).expect("its code");
    assert_eq!(code.from_file + code.held, code.vma.end - code.vma.start, "{code:?}");
}

/// The ways crashes ends here. Only on x86-64 does the processor give no
/// address for one that no program can have.
fn kinds() -> &'static [&'static str] {
    if cfg!(target_arch = "x86_64") {
        &["null", "constant", "stack", "jump", "abort", "wild"]
    } else {
        &["null", "constant", "stack", "jump", "abort"]
    }
}

/// A core file gdb writes of a program that has crashed under it says which
/// signal it was, at what address and in which thread.
#[test]
fn a_crash_under_gdb_says_its_signal_address_and_thread() {
    let Some(program) = built!("MLV_CRASHES") else { return };
    let dir = Dir::new("gdb");
    for kind in kinds() {
        let file = dir.0.join(format!("core-{kind}"));
        let write = format!("generate-core-file {}", file.display());
        let mut command = Command::new("gdb");
        command.args(["-batch", "-nx", "-ex", "set debuginfod enabled off", "-ex", "run", "-ex", &write, "--args"]);
        let Some(out) = run(command.arg(program).arg(kind)) else {
            return skip(Need::Gdb, "gdb runs the program and writes its core file");
        };
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        if text.contains("ptrace: Operation not permitted") {
            return skip(Need::Ptrace, "gdb may not trace the program it starts");
        }
        assert!(file.exists(), "gdb wrote no core file:\n{text}");
        check_crash(&file, kind, Writer::Gdb, &said(&out.stdout));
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
        check_crash(file, kind, Writer::Kernel, &said(&out.stdout));
    }
}
