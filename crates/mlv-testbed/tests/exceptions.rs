//! As root, memlive probes the return of the C++ operators new of malloc
//! libraries (jemalloc, mimalloc, tcmalloc). The kernel probes a return by
//! putting its own trampoline in place of the return address, which C++'s
//! unwinder cannot step through: a std::bad_alloc thrown by such an operator
//! ended the program in std::terminate. The program that catches it must go on,
//! however it came under memlive and whenever it throws, and its allocations
//! after the throws must still be traced. Where memlive cannot save the program, it
//! leaves these operators alone and says so.
//!
//! Each test runs its programs at the same time: the kernel needs seconds to take the
//! probes off each of them, and waits for most of that time.
//!
//! Needs root, and each allocator's development files (see allocators.rs);
//! without them the test, or that allocator's part of it, says it skips.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use common::Pipeline;
use mlv_core::heap::Omitted;
use mlv_core::ledger::{Layer, Loss, WITHOUT_NEW};
use mlv_core::{Collector, Message};
use mlv_testkit::{Need, built_part, skip, skip_part};
use mlv_trace::operators::{self, ProbeNew};
use mlv_trace::{AllocMode, TraceConfig, Tracer, is_malloc_library};

/// The program that raises its exceptions itself, not in a library.
const OWN: &str = "jemalloc, with an unwinder of its own";

/// The same, in which nothing names the functions that do so.
const UNNAMED: &str = "jemalloc, with an unwinder of its own that nothing names";

/// The throwing program built against each malloc library found, shared or
/// linked into it, and with the functions that raise its exceptions in a library
/// or in the program itself; each one the build could not make is a part of the
/// test that says it skips.
fn programs() -> Vec<(&'static str, &'static str)> {
    [
        ("jemalloc", built_part!("MLV_THROWING_JEMALLOC")),
        ("jemalloc, linked in", built_part!("MLV_THROWING_JEMALLOC_LINKED")),
        ("tcmalloc", built_part!("MLV_THROWING_TCMALLOC_SHARED")),
        ("tcmalloc, linked in", built_part!("MLV_THROWING_TCMALLOC")),
        (OWN, built_part!("MLV_THROWING_OWN")),
        (UNNAMED, built_part!("MLV_THROWING_OWN_STRIPPED")),
        ("mimalloc", built_part!("MLV_THROWING_MIMALLOC")),
    ]
    .into_iter()
    .filter_map(|(name, program)| Some((name, program?)))
    .collect()
}

/// Whether `program`, untraced, catches its three std::bad_alloc, run with
/// `arg` (see `throws_and_catches`).
fn catches_on_its_own(program: &str, arg: &str) -> bool {
    let mut child = Command::new(program)
        .arg(arg)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // One that ends at its start reads nothing.
    let _ = child.stdin.take().unwrap().write_all(b"go\ngo\n");
    let out = child.wait_with_output().unwrap();
    out.status.success() && String::from_utf8_lossy(&out.stdout).contains("caught 3")
}

/// The programs that catch their three std::bad_alloc without memlive, run with `arg`: some
/// allocators abort rather than throw (mimalloc's operator new calls abort when memory
/// runs out).
fn programs_that_catch(arg: &str) -> Vec<(&'static str, &'static str)> {
    let mut programs = programs();
    programs.retain(|(name, program)| {
        let catches = catches_on_its_own(program, arg);
        if !catches {
            skip_part(Need::Platform, format!("{name}: its operator new aborts instead of throwing std::bad_alloc"));
        }
        catches
    });
    programs
}

/// Runs `run` on all `items` at the same time.
fn at_once<T: Send>(items: Vec<T>, run: impl Fn(T) + Sync) {
    let run = &run;
    std::thread::scope(|scope| {
        for item in items {
            scope.spawn(move || run(item));
        }
    });
}

/// How the program comes under memlive.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Start {
    /// While it runs.
    Attached,
    /// From its first instruction on.
    Launched,
    /// It is what a shell that memlive traces executes.
    Executed,
    /// As above, and the shell has the program's malloc library already: its operators
    /// new are probed as the program starts.
    ExecutedOnIt,
}

/// However the program came under memlive. Each comes in one way here, and in the two
/// others where it throws all the time, below.
#[test]
fn a_bad_alloc_thrown_through_a_probed_operator_is_caught() {
    throws_and_catches("0", &[Start::Attached, Start::Launched, Start::Executed], TraceConfig::default());
}

/// A new handler that throws and catches an exception of its own, inside a
/// probed operator new, which then tries again and returns a block: the
/// block is traced, and the throws after go through as above.
#[test]
fn a_block_returned_after_an_exception_caught_inside_the_operator_is_traced() {
    throws_and_catches("room", &[Start::Attached], TraceConfig::default());
}

/// A catch inside a probed operator new, of the new handler or of the operator itself,
/// that throws the exception again: it leaves the operator all the same.
#[test]
fn an_exception_that_a_catch_inside_the_operator_throws_again_is_caught() {
    throws_and_catches("again", &[Start::Attached], TraceConfig::default());
}

/// The operators new of the shell's malloc library are probed. The program that the shell
/// executes has the same library, and maybe other functions that raise the exceptions:
/// they get their probes too, or the operators lose theirs.
#[test]
fn a_bad_alloc_is_caught_in_a_program_whose_library_is_probed_already() {
    throws_and_catches("0", &[Start::ExecutedOnIt], TraceConfig::default());
}

/// A process forked inside a probed operator new, by a new handler, throws first. It has
/// the operator's call on its stack, and memlive does not follow it. The program keeps the
/// operator's return address off the start of a page: memlive cannot put it back there
/// after a fork, and the exception ends the program (see `too_much_in_mid_page` in
/// cpp/throwing.cpp).
#[test]
fn a_child_that_throws_out_of_the_operator_it_was_forked_in_goes_on() {
    throws_and_catches("fork", &[Start::Attached], TraceConfig::default());
}

/// Whatever memlive is about at that moment: it puts its probes on the program, or
/// takes them off, or the program has just begun, and its first allocations throw.
#[test]
fn a_program_that_throws_all_the_time_goes_on() {
    throws_and_catches("always", &[Start::Launched, Start::Executed, Start::Attached], TraceConfig::default());
}

/// As above, with the blocks alone, which the kernel side keeps.
#[test]
fn a_program_that_throws_all_the_time_goes_on_with_the_live_blocks_alone() {
    let config = TraceConfig { alloc: AllocMode::State, ..TraceConfig::default() };
    throws_and_catches("always", &[Start::Executed, Start::Attached, Start::Launched], config);
}

/// The environment variable that names the process a stand-in for memlive is to trace,
/// and whether through tracefs.
const STAND_IN: &str = "MLV_EXCEPTIONS_STAND_IN";

/// memlive in a process of its own, for the test below: traces another until it is killed.
#[test]
fn stand_in_for_memlive() {
    let Ok(traced) = std::env::var(STAND_IN) else { return };
    mlv_proc::launch::raise_open_files_limit();
    let (pid, per_thread_probes) = traced.split_once(' ').unwrap();
    let config = TraceConfig { per_thread_probes: per_thread_probes == "true", ..TraceConfig::default() };
    let (tx, rx) = mpsc::sync_channel(1 << 16);
    let _tracer = Tracer::start(pid.parse().unwrap(), config, tx, None).expect("starting eBPF tracing");
    println!("traced");
    rx.iter().for_each(drop);
}

/// If memlive is killed, the kernel takes its probes off, one after another, which takes
/// seconds. Every second program has probes that memlive put there without tracefs.
#[test]
fn a_program_that_throws_all_the_time_goes_on_when_memlive_is_killed() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let programs = programs_that_catch("always").into_iter().zip([true, false].into_iter().cycle());
    let traced = programs.map(|((name, program), per_thread)| {
        let throwing = Throwing::run(&format!("{name}, probes on each thread: {per_thread}"), program, "always");
        let mut memlive = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "stand_in_for_memlive", "--nocapture"])
            .env(STAND_IN, format!("{} {per_thread}", throwing.child.id()))
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting a stand-in for memlive");
        let mut said = BufReader::new(memlive.stdout.take().unwrap()).lines();
        let traced = said.any(|line| line.unwrap().ends_with("traced"));
        (throwing, memlive, traced)
    });
    at_once(traced.collect(), |(mut throwing, mut memlive, traced)| {
        memlive.kill().unwrap();
        // It ends once all its files are closed.
        memlive.wait().unwrap();
        assert!(traced, "{}: not traced", throwing.name);
        throwing.goes_on();
        throwing.says("caught 3");
        throwing.goes_on();
        throwing.says("done");
        assert!(throwing.child.wait().unwrap().success(), "{}", throwing.name);
    });
}

/// With no room for the throwing operator's state in the table of calls in progress:
/// eight threads wait inside operator new while it throws, and the table has room for
/// four. The kernel probes its return all the same, and keeps where the return address is.
#[test]
fn a_bad_alloc_thrown_with_the_table_of_calls_full_is_caught() {
    let config = TraceConfig { alloc_state_entries: Some(4), ..TraceConfig::default() };
    throws_and_catches("8", &[Start::Attached], config);
}

/// The probes come one after another, or go, while the program allocates without a pause.
/// All that it allocates after that is traced. No call counts as one inside another that
/// memlive saw begin, but not return, and none as one whose state was lost.
#[test]
fn a_program_that_allocates_while_its_probes_come_or_go_is_traced_from_then_on() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    mlv_proc::launch::raise_open_files_limit();
    let started = programs().into_iter().filter_map(|(name, program)| {
        let start = match name {
            // The probes come: to a library that the shell does not have, and to the
            // program's own malloc.
            "jemalloc" | "tcmalloc, linked in" => Start::Executed,
            // They go from the operators, which the shell's library has too.
            UNNAMED => Start::ExecutedOnIt,
            _ => return None,
        };
        Some(Traced::start(name, program, "busy", start, TraceConfig::default()))
    });
    let traced = started.collect();
    wait_for_open_probes();
    at_once(traced, |traced: Traced| traced.goes_on("busy", &TraceConfig::default()));
}

/// Without probes on the operators, as where the kernel refuses the program that puts a
/// return address back, a std::bad_alloc passes them as if there was no memlive.
#[test]
fn a_bad_alloc_passes_operators_that_are_left_alone() {
    let config = TraceConfig { probe_new: ProbeNew::Never, ..TraceConfig::default() };
    throws_and_catches("0", &[Start::Attached], config);
}

/// The throwing program and its output.
struct Throwing {
    name: String,
    child: Child,
    out: BufReader<std::process::ChildStdout>,
}

impl Throwing {
    /// `program` run with `arg`, ready.
    fn run(name: &str, program: &str, arg: &str) -> Throwing {
        let mut command = Command::new(program);
        command.arg(arg).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().expect("starting throwing");
        let out = BufReader::new(child.stdout.take().unwrap());
        let mut throwing = Throwing { name: name.to_string(), child, out };
        throwing.says("ready");
        throwing
    }

    /// `program` run with `arg` and brought under memlive as `start` says.
    fn start(
        name: &str,
        program: &str,
        arg: &str,
        start: Start,
        config: TraceConfig,
    ) -> (Throwing, Tracer, Receiver<Message>) {
        let traced = |child: &Child| {
            let (tx, rx) = mpsc::sync_channel(1 << 16);
            (Tracer::start(child.id(), config.clone(), tx, None).expect("starting eBPF tracing"), rx)
        };
        let of = |mut child: Child| {
            let out = BufReader::new(child.stdout.take().unwrap());
            Throwing { name: format!("{name}, {start:?}"), child, out }
        };
        let (throwing, tracer, rx) = match start {
            Start::Attached => {
                let throwing = Throwing::run(&format!("{name}, {start:?}"), program, arg);
                let (tracer, rx) = traced(&throwing.child);
                (throwing, tracer, rx)
            }
            Start::Launched => {
                let (child, tracer, rx) = common::launch_traced(program, &[arg], config.clone());
                let mut throwing = of(child);
                throwing.says("ready");
                (throwing, tracer, rx)
            }
            Start::Executed | Start::ExecutedOnIt => {
                let mut shell = common::shell_to_execute(Path::new(program), &[arg]);
                if start == Start::ExecutedOnIt {
                    shell.env("LD_PRELOAD", malloc_library(program).expect("a malloc library"));
                }
                let mut throwing = of(shell.stderr(Stdio::piped()).spawn().expect("starting a shell"));
                waits_for_a_line(throwing.child.id());
                let (tracer, rx) = traced(&throwing.child);
                throwing.goes_on();
                throwing.says("ready");
                (throwing, tracer, rx)
            }
        };
        let probed = tracer.allocator.clone().unwrap_or_else(|e| panic!("{}: {e}", throwing.name));
        eprintln!("{}: probed {probed}", throwing.name);
        (throwing, tracer, rx)
    }

    /// Gives the program the line that it waits for. If it has ended, `says` tells how.
    fn goes_on(&mut self) {
        let _ = writeln!(self.child.stdin.as_mut().unwrap(), "go");
    }

    /// Waits for the program's next line, besides those of the blocks it got, which is to
    /// be `expected`.
    fn says(&mut self, expected: &str) {
        let mut line = String::new();
        while line.is_empty() || line.starts_with("got ") {
            line.clear();
            if self.out.read_line(&mut line).unwrap() == 0 {
                let mut err = String::new();
                let _ = self.child.stderr.as_mut().map(|stderr| stderr.read_to_string(&mut err));
                panic!("{}: the program ended: {:?} {err}", self.name, self.child.wait().unwrap());
            }
        }
        assert_eq!(line.trim(), expected, "{}", self.name);
    }
}

/// Waits until the shell `pid` sleeps, its libraries mapped.
fn waits_for_a_line(pid: u32) {
    let read = |file: &str| std::fs::read_to_string(format!("/proc/{pid}/{file}")).unwrap_or_default();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !(read("maps").contains("/libc.so") && read("stat").contains(") S ")) {
        assert!(Instant::now() < deadline, "the shell does not wait for its line");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The malloc library that `program` needs, unless its malloc is linked in.
fn malloc_library(program: &str) -> Option<PathBuf> {
    let objects = mlv_proc::launch::loaded_objects(Path::new(program));
    objects.into_iter().map(|(_, path)| path).find(|path| is_malloc_library(&path.to_string_lossy()))
}

/// The files of process `pid`, which runs `program`, that have probes. memlive names a
/// file by where the process maps it, or as the program of this process: the probes that
/// another process with the same library has are told from these.
fn probed_files(program: &str, pid: u32) -> Vec<String> {
    let probes = std::fs::read_to_string("/sys/kernel/tracing/uprobe_events").expect("reading the uprobes");
    let mut files = mlv_proc::mapped::read(pid).unwrap_or_default();
    files.retain(|m| probes.contains(&format!("/proc/{pid}/map_files/{:x}-{:x}:", m.start, m.end)));
    let of_program = probes.contains(&format!("/proc/{pid}/exe:")).then(|| program.to_string());
    files.iter().map(|m| m.name().into_owned()).chain(of_program).collect()
}

/// How often memlive said that it does not trace the memory from `new`.
fn without_new(p: &Pipeline) -> u64 {
    p.model.ledger().warned(Collector::Ebpf, WITHOUT_NEW).map_or(0, |note| note.count)
}

/// How many live blocks of `size` bytes a function has made whose name starts with
/// `function`.
fn made_in(p: &Pipeline, size: u64, function: &str) -> usize {
    let heap = p.model.heap();
    let of = |stack| heap.stack(stack).and_then(|s| s.site()).is_some_and(|site| site.starts_with(function));
    heap.allocations().filter(|(_, al)| al.size == size && of(al.stack)).count()
}

/// Gives `p` what comes from `rx` until it `has` what is waited for, for a minute at most:
/// a slow machine needs seconds to read the names in the files of all programs.
fn wait(p: &mut Pipeline, rx: &Receiver<Message>, has: &dyn Fn(&Pipeline) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !has(p) && Instant::now() < deadline {
        p.settle(rx, Duration::from_millis(100));
    }
}

/// Waits until the probes that are defined are open too: until this process, in which
/// memlive runs for all programs of the test, has opened none for half a second.
fn wait_for_open_probes() {
    let is_probe = |file: &std::fs::DirEntry| {
        file.path().read_link().is_ok_and(|file| file.as_os_str() == "anon_inode:[perf_event]")
    };
    let open = || std::fs::read_dir("/proc/self/fd").unwrap().flatten().filter(is_probe).count();
    let mut before = 0;
    while open() != before {
        before = open();
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// A throwing program that memlive traces, and what it has told of it.
struct Traced {
    throwing: Throwing,
    tracer: Tracer,
    rx: Receiver<Message>,
    p: Pipeline,
    /// memlive leaves its operators new alone.
    left_alone: bool,
}

impl Traced {
    /// `program` run with `arg` and brought under memlive as `start` says, with `config`.
    fn start(name: &str, program: &str, arg: &str, start: Start, config: TraceConfig) -> Traced {
        let left_alone = name == UNNAMED
            || match config.probe_new {
                ProbeNew::Always => false,
                ProbeNew::Never => true,
                ProbeNew::IfHarmless => mlv_trace::signs_return_addresses() || operators::is_locked_down(),
            };
        let (mut throwing, tracer, rx) = Throwing::start(name, program, arg, start, config);
        let mut p = Pipeline::new();
        if left_alone {
            p.expected.push(WITHOUT_NEW);
        }
        if start == Start::Executed {
            // Its malloc library, which the shell does not have.
            p.expected.push("the program loaded ");
        }
        // memlive sees what the shell executed, before that throws.
        if matches!(start, Start::Executed | Start::ExecutedOnIt) {
            let pid = throwing.child.id();
            let seen = |p: &Pipeline| match start {
                _ if left_alone => without_new(p) == 1,
                // All probes are there already, unless it raises the exceptions itself.
                Start::ExecutedOnIt if name != OWN => true,
                _ => probed_files(program, pid).iter().any(|file| file == program || is_malloc_library(file)),
            };
            wait(&mut p, &rx, &seen);
            let ended = throwing.child.try_wait();
            assert!(seen(&p), "{}: memlive has not seen the program (its end: {ended:?})", throwing.name);
        }
        Traced { throwing, tracer, rx, p, left_alone }
    }

    /// The program throws, unless it is `busy`, and goes on, as `throws_and_catches` says.
    fn goes_on(self, arg: &str, config: &TraceConfig) {
        let Traced { mut throwing, tracer, rx, mut p, left_alone } = self;
        let name = throwing.name.clone();
        throwing.goes_on();
        throwing.says(if arg == "busy" { "caught 0" } else { "caught 3" });
        // The 100 blocks made after the throws are traced.
        let kept = if left_alone { 0 } else { 100 };
        wait(&mut p, &rx, &|p| made_in(p, 64, "keep_one") == kept && without_new(p) == left_alone as u64);
        p.settle(&rx, Duration::from_millis(300));
        assert_eq!(made_in(&p, 64, "keep_one"), kept, "{name}: blocks of keep_one traced after the throws");
        let by_malloc = p.model.heap().allocations().filter(|(_, al)| al.size == 1234).count();
        assert_eq!(by_malloc, if arg == "busy" { 100 } else { 0 }, "{name}: blocks of by_malloc traced");
        if config.alloc_state_entries.is_none() {
            // Also where one operator new jumps to another, as in the jemalloc that is linked in.
            let lost = p.model.ledger().count(Loss::EbpfState(Layer::Heap));
            assert_eq!(lost, 0, "{name}: calls whose state was lost");
            // The catch frees the memory of the exception, which the operator allocated.
            let heap = p.model.heap();
            assert_eq!(heap.error_count(), 0, "{name}: {:?}", heap.errors());
        }
        let omitted = left_alone.then_some(Omitted::FromNew);
        assert_eq!((without_new(&p), p.model.heap().omitted()), (left_alone as u64, omitted), "{name}");
        if arg == "room" && !left_alone {
            let roomy = made_in(&p, 64 << 20, "roomy");
            assert_eq!(roomy, 1, "{name}: the block of roomy, returned after the catch inside its operator new");
        }
        if arg == "always" {
            // memlive leaves while the program throws.
            drop(tracer);
            std::thread::sleep(Duration::from_millis(100));
            throwing.goes_on();
            throwing.says("done");
        } else {
            throwing.goes_on();
            throwing.says("done");
            // Each delete[] is one free, also where it jumps to another function.
            wait(&mut p, &rx, &|p| made_in(p, 64, "keep_one") == 0);
            let repeated = p.model.ledger().count(Loss::RepeatedFree);
            assert_eq!((made_in(&p, 64, "keep_one"), repeated), (0, 0), "{name}: blocks left, frees dropped");
            drop(tracer);
        }
        assert!(throwing.child.wait().unwrap().success(), "{name}");
    }
}

/// Runs the throwing program built against each malloc library, traced with `config`,
/// with `arg`: the number of threads waiting inside operator new while it throws, or how
/// it throws (see cpp/throwing.cpp). They come under memlive as `starts` say in turn: the
/// first program as the first says, and so on. Where the operators are left alone,
/// memlive says once that their blocks are not traced.
fn throws_and_catches(arg: &str, starts: &[Start], config: TraceConfig) {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    mlv_proc::launch::raise_open_files_limit();
    let mut programs = programs_that_catch(arg);
    if starts == [Start::ExecutedOnIt] {
        programs.retain(|(_, program)| malloc_library(program).is_some());
    }
    // One after the other: Linux 6.6.0 can fail if two open the file of a tracepoint at the
    // same moment for the first time.
    let started = programs.into_iter().zip(starts.iter().cycle());
    let traced = started.map(|((name, program), &start)| Traced::start(name, program, arg, start, config.clone()));
    let traced = traced.collect();
    wait_for_open_probes();
    at_once(traced, |traced: Traced| traced.goes_on(arg, &config));
}
