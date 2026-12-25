//! The preload agent walks the call stacks of a program built without frame
//! pointers whole, with the call frame information of the code on them
//! (`--unwind auto`, the default); by frame pointers alone it gets only the
//! frame that calls malloc.
//!
//! Needs gcc (the programs are built here) and a memlive built with the
//! agent; otherwise the test says it skips and passes.

mod common;

use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use mlv_core::{Body, Message};
use mlv_testkit::{Need, skip};
use mlv_trace::agent::{Agent, AgentConfig};

const PROGRAM: &str = r#"
#include <stdio.h>
#include <stdlib.h>
__attribute__((noinline)) void *leaf(int n) { void *p = malloc(32 + n); __asm__ volatile("" : : "r"(p) : "memory"); return p; }
__attribute__((noinline)) void *middle(int n) { void *p = leaf(n * 2); __asm__ volatile("" ::: "memory"); return p; }
__attribute__((noinline)) void *outer(int n) { void *p = middle(n + 1); __asm__ volatile("" ::: "memory"); return p; }
int main(void) {
    printf("%lu %lu %lu %lu\n", (unsigned long)leaf, (unsigned long)middle, (unsigned long)outer, (unsigned long)main);
    fflush(stdout);
    void *keep[16] = {0};
    for (int i = 0; i < 200; i++) { free(keep[i & 15]); keep[i & 15] = outer(i & 7); }
    return 0;
}
"#;

/// The stacks of the program's allocations of 32 bytes or more, and the
/// addresses of leaf, middle, outer and main.
fn stacks(unwind: bool, exe: &std::path::Path) -> (Vec<Vec<u64>>, [u64; 4]) {
    let run = run_with(AgentConfig { unwind, ..AgentConfig::default() }, exe, &[], None);
    let f = &run.lines[0];
    (run.allocations.into_iter().map(|(_, s)| s).collect(), [f[0], f[1], f[2], f[3]])
}

/// What a run of a program under the agent gave.
struct Run {
    /// The size and stack of each allocation of 32 bytes or more.
    allocations: Vec<(u64, Vec<u64>)>,
    /// Whether each of those stacks was cut at the frames kept.
    cut: Vec<bool>,
    /// The numbers each line of its output holds.
    lines: Vec<Vec<u64>>,
    status: std::process::ExitStatus,
}

/// Runs `exe` with `args` under the agent configured so, its libraries
/// first looked for in `libraries`, to its end.
fn run_with(
    cfg: AgentConfig,
    exe: &std::path::Path,
    args: &[&std::path::Path],
    libraries: Option<&std::path::Path>,
) -> Run {
    let agent = Agent::create(&cfg).expect("creating the agent");
    let mut cmd = Command::new(exe);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped());
    if let Some(dir) = libraries {
        cmd.env("LD_LIBRARY_PATH", dir);
    }
    for (k, v) in agent.env() {
        cmd.env(k, v);
    }
    let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
    let pid = held.pid();
    agent.set_target(pid);
    let (tx, rx) = mlv_core::pipeline();
    let reader = agent.start(pid, tx, mlv_proc::clock::monotonic_ns, None).expect("starting the agent reader");
    let mut child = held.release().expect("starting the program");
    let mut out = String::new();
    child.stdout.take().unwrap().read_to_string(&mut out).unwrap();
    let status = child.wait().unwrap();
    let lines = out.lines().map(|l| l.split_whitespace().map(|w| w.parse().unwrap()).collect()).collect();
    let (mut frames, mut cuts, mut used) =
        (std::collections::HashMap::new(), std::collections::HashMap::new(), Vec::new());
    // Everything the program allocated is in the rings: read until quiet.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut quiet = 0;
    while quiet < 10 && Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Message::Events(events)) => {
                quiet = 0;
                for e in events {
                    match e.body {
                        Body::Stack { id, frames: fr, cut } => {
                            frames.insert(id, fr);
                            cuts.insert(id, cut);
                        }
                        Body::Alloc { size, stack, .. } if size >= 32 => used.push((size, stack)),
                        _ => {}
                    }
                }
            }
            Ok(_) => quiet = 0,
            Err(_) => quiet += 1,
        }
    }
    drop(reader);
    let used: Vec<_> = used.into_iter().filter(|(_, s)| frames.contains_key(s)).collect();
    let allocations = used.iter().map(|&(size, s)| (size, frames[&s].clone())).collect();
    let cut = used.iter().map(|(_, s)| cuts.get(s) == Some(&true)).collect();
    Run { allocations, cut, lines, status }
}

/// Calls DEPTH functions deep (its first argument), and allocates a block
/// of 4 000 bytes there, ten times: its stack is about DEPTH + 5 frames,
/// main's and the C library's included. With a second argument, it waits
/// for a line on its input first.
const DEEP: &str = r#"
#include <stdio.h>
#include <stdlib.h>
static volatile long sink;
__attribute__((noinline)) static void *down(int depth) {
    if (depth > 0) { void *p = down(depth - 1); sink++; return p; }
    void *p = malloc(4000);
    __asm__ volatile("" : : "r"(p) : "memory");
    return p;
}
int main(int argc, char **argv) {
    int depth = argc > 1 ? atoi(argv[1]) : 40;
    char line[8];
    if (argc > 2 && !fgets(line, sizeof line, stdin)) return 1;
    for (int i = 0; i < 10; i++) free(down(depth));
    return 0;
}
"#;

/// The DEEP program, built in a directory of its own, or None if gcc could
/// not build it.
fn deep_program(name: &str) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let dir = std::env::temp_dir().join(format!("mlv-unwind-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, exe) = (dir.join("deep.c"), dir.join("deep"));
    std::fs::write(&src, DEEP).unwrap();
    let built = Command::new("gcc").args(["-O1", "-fno-omit-frame-pointer", "-o"]).arg(&exe).arg(&src).status();
    built.is_ok_and(|s| s.success()).then_some((dir, exe))
}

/// The agent walks one frame more than it keeps: a stack deeper than the
/// frames kept is cut there, its innermost frames kept, and says so; a
/// stack that ends at the frames kept is whole.
#[test]
fn a_stack_deeper_than_the_frames_kept_is_cut_and_says_so() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let Some((dir, exe)) = deep_program("cut") else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    // The stack of the block of 4 000 bytes, DEPTH calls deep, keeping KEEP frames.
    let block = |depth: &str, keep: u32| -> (Vec<u64>, bool) {
        let cfg = AgentConfig { max_frames: keep, ..AgentConfig::default() };
        let run = run_with(cfg, &exe, &[std::path::Path::new(depth)], None);
        assert!(run.status.success());
        let mut seen: Vec<(Vec<u64>, bool)> = run
            .allocations
            .into_iter()
            .zip(run.cut)
            .filter(|((size, _), _)| *size == 4000)
            .map(|((_, s), c)| (s, c))
            .collect();
        assert_eq!(seen.len(), 10, "the program's ten blocks");
        seen.dedup();
        assert_eq!(seen.len(), 1, "one stack: {seen:x?}");
        seen.remove(0)
    };
    // Ten calls deep, the whole stack fits in 64 frames, the most kept.
    let (whole, cut) = block("10", 64);
    let n = whole.len();
    assert!(!cut && (14..31).contains(&n), "{n} frames, cut: {cut}");
    // Kept exactly, it is whole; one frame fewer, it is cut. (Each run
    // places the program elsewhere: the frames' addresses differ.)
    let depth = |(s, cut): (Vec<u64>, bool)| (s.len(), cut);
    assert_eq!(depth(block("10", n as u32)), (n, false));
    assert_eq!(depth(block("10", n as u32 - 1)), (n - 1, true));
    // Forty calls deep, by default: its innermost 16 frames, cut.
    let (s, cut) = block("40", AgentConfig::default().max_frames);
    assert_eq!((s.len(), cut), (16, true));
    assert_eq!(s[1..], [s[1]; 15], "the frames of the recursion: {s:x?}");
    // Keeping more (`--frames`): cut at 32, whole within 64.
    assert_eq!(depth(block("40", 32)), (32, true));
    let (s, cut) = block("40", 64);
    assert!(!cut && (44..64).contains(&s.len()), "{} frames, cut: {cut}", s.len());
    std::fs::remove_dir_all(&dir).ok();
}

/// An operator new without a frame pointer, as Fedora's libstdc++ has: made
/// with malloc, built without frame pointers into a file named as libstdc++ is.
const FRAMELESS_NEW: &str = r#"
#include <stdlib.h>
void *_Znwm(unsigned long n) { void *p = malloc(n); if (!p) abort(); __asm__ volatile("" : : "r"(p) : "memory"); return p; }
"#;

/// A program with frame pointers that allocates through that operator new
/// from two functions, its sites: 32 to 39 bytes from site_a, 48 to 55
/// from site_b.
const THROUGH_NEW: &str = r#"
#include <stdio.h>
void *_Znwm(unsigned long n);
__attribute__((noinline)) void *site_a(unsigned long n) { void *p = _Znwm(32 + n); __asm__ volatile("" ::: "memory"); return p; }
__attribute__((noinline)) void *site_b(unsigned long n) { void *p = _Znwm(48 + n); __asm__ volatile("" ::: "memory"); return p; }
int main(void) {
    printf("%lu %lu %lu\n", (unsigned long)site_a, (unsigned long)site_b, (unsigned long)main);
    fflush(stdout);
    void *keep[200];
    for (int i = 0; i < 200; i++) keep[i] = (i & 1) ? site_b(i & 7) : site_a(i & 7);
    __asm__ volatile("" : : "r"(keep) : "memory");
    return 0;
}
"#;

/// Where the C++ library's operator new keeps no frame pointer, a walk by
/// frame pointers skips the code that called new; the call frame
/// information finds it, and main above it.
#[test]
fn the_callers_of_a_frameless_operator_new_are_found() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let dir = std::env::temp_dir().join(format!("mlv-unwind-{}-new", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (lib_src, src, lib, exe) =
        (dir.join("new.c"), dir.join("through.c"), dir.join("libstdc++.so.6"), dir.join("through"));
    std::fs::write(&lib_src, FRAMELESS_NEW).unwrap();
    std::fs::write(&src, THROUGH_NEW).unwrap();
    let built = Command::new("gcc")
        .args(["-O2", "-fomit-frame-pointer", "-fasynchronous-unwind-tables", "-shared", "-fPIC", "-o"])
        .arg(&lib)
        .arg(&lib_src)
        .status()
        .is_ok_and(|s| s.success())
        && Command::new("gcc")
            .args(["-O2", "-fno-omit-frame-pointer", "-o"])
            .arg(&exe)
            .arg(&src)
            .arg("-L")
            .arg(&dir)
            .arg("-l:libstdc++.so.6")
            .status()
            .is_ok_and(|s| s.success());
    if !built {
        return skip(Need::Gcc, "gcc could not build the library and the program");
    }
    if cfg!(target_arch = "x86_64") {
        let data = std::fs::read(&lib).unwrap();
        assert!(
            !mlv_trace::frameless::table(&data).unwrap().is_empty(),
            "the library's operator new should lose frames"
        );
    }
    // A return address lies just after its function's start.
    let within = |a: u64, f: u64| a > f && a < f + 0x80;
    // The second and third frames of each allocation through operator new,
    // the first being in operator new itself.
    let callers = |unwind: bool| {
        let run = run_with(AgentConfig { unwind, ..AgentConfig::default() }, &exe, &[], Some(&dir));
        let through: Vec<(u64, Vec<u64>)> = run.allocations.into_iter().filter(|(size, _)| *size < 64).collect();
        (through, run.lines[0].clone())
    };
    let (found, f) = callers(true);
    assert!(found.len() >= 150, "allocations through operator new seen: {}", found.len());
    for (size, s) in &found {
        let site = if *size < 48 { f[0] } else { f[1] };
        assert!(s.len() >= 3 && within(s[1], site), "{size} bytes: {s:x?}, site at {site:#x} ({f:x?})");
        assert!(s[2] > f[2] && s[2] < f[2] + 0x200, "{size} bytes: {s:x?}, then main at {:#x}", f[2]);
    }
    let (lost, f) = callers(false);
    assert!(lost.len() >= 150, "allocations through operator new seen by frame pointers: {}", lost.len());
    assert!(
        lost.iter().all(|(_, s)| s.len() < 2 || (!within(s[1], f[0]) && !within(s[1], f[1]))),
        "frame pointers alone found the sites: the test shows nothing"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// C++'s library allocates in its own constructor, before the program's
/// code runs: those stacks too are walked (with the C runtime's unwinder,
/// which the agent used before it read the call frame information itself, they
/// were not: the agent had not looked it up yet).
const CXX_PART: &str = r#"
#include <string>
std::string *kept = new std::string(64, 'x');
"#;

#[test]
fn stacks_of_code_without_frame_pointers_are_whole() {
    check_unwinding("gcc", "chain.c", PROGRAM, &[]);
}

/// A function can have variables of any size. gcc for aarch64 saves the return address
/// below them, unless it protects the stack: far from where the caller's frame begins.
#[test]
fn stacks_through_functions_with_large_variables_are_whole() {
    let mut source = String::from(PROGRAM);
    for (function, bytes) in [("middle", 100_000), ("outer", 3_000_000)] {
        let start = format!("void *{function}(int n) {{");
        let room = format!("{start} volatile char room[{bytes}]; room[n] = 1; __asm__(\"\" : : \"r\"(room));");
        assert!(source.contains(&start));
        source = source.replace(&start, &room);
    }
    check_unwinding("gcc", "large.c", &source, &["-fno-stack-protector"]);
    check_unwinding("gcc", "protected.c", &source, &["-fstack-protector-strong"]);
}

/// A program linked for huge pages has gaps between its segments. The dynamic
/// loader then tells the agent of the segment with the code alone, and the call
/// frame information lies in another.
#[test]
fn stacks_of_a_program_with_gaps_between_its_segments_are_whole() {
    check_unwinding("gcc", "gaps.c", PROGRAM, &["-Wl,-z,separate-code", "-Wl,-z,max-page-size=0x200000"]);
}

#[test]
fn stacks_of_a_cxx_program_without_frame_pointers_are_whole() {
    check_unwinding("g++", "chain.cpp", &format!("{CXX_PART}{PROGRAM}"), &[]);
}

/// Builds `source` with `compiler` and `flags`, without frame pointers, and checks
/// the stacks of its allocations through leaf, middle and outer, up to main,
/// with the call frame information and by frame pointers alone.
fn check_unwinding(compiler: &str, file: &str, source: &str, flags: &[&str]) {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let dir = std::env::temp_dir().join(format!("mlv-unwind-{}-{file}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, exe) = (dir.join(file), dir.join("chain"));
    std::fs::write(&src, source).unwrap();
    let built =
        Command::new(compiler).args(["-O2", "-fomit-frame-pointer"]).args(flags).arg("-o").args([&exe, &src]).status();
    if !built.is_ok_and(|s| s.success()) {
        let need = if compiler == "g++" { Need::Gxx } else { Need::Gcc };
        return skip(need, format!("{compiler} could not build the program"));
    }
    // A return address lies in the function after its start, and before
    // the next one (gcc lays leaf, middle and outer out in order; main is
    // elsewhere).
    let within = |a: u64, f: &[u64; 4], i: usize| a > f[i] && (i >= 2 || a < f[i + 1]) && a < f[i] + 0x200;
    // The allocations made through leaf (not, say, stdio's buffer).
    let through = |(all, f): (Vec<Vec<u64>>, [u64; 4])| {
        (all.into_iter().filter(|s| !s.is_empty() && within(s[0], &f, 0)).collect::<Vec<_>>(), f)
    };
    let (whole, f) = through(stacks(true, &exe));
    assert!(whole.len() >= 150, "allocations through leaf seen: {}", whole.len());
    for s in &whole {
        let chain = s.len() >= 4 && (0..4).all(|i| within(s[i], &f, i));
        assert!(chain, "leaf, middle, outer and main expected: {s:x?} for {f:x?}");
    }
    let (cut, f) = through(stacks(false, &exe));
    assert!(cut.len() >= 150, "the frame calling malloc is right either way");
    assert!(cut.iter().all(|s| s.len() < 2 || !within(s[1], &f, 1)), "frame pointers do not see middle");
    std::fs::remove_dir_all(&dir).ok();
}

/// The chain of functions of [`PROGRAM`], each with a large frame, run on stacks
/// that the program makes: first on the main thread, then on another. Between
/// two rounds, the main thread allocates on its own stack.
const FIBERS: &str = r#"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <ucontext.h>
#define SIZE (64 << 10)
#define ROOM volatile char room[3000]; room[n] = 1
__attribute__((noinline)) void *leaf(int n) { ROOM; void *p = malloc(700 + n + room[n]); __asm__ volatile("" : : "r"(p) : "memory"); return p; }
__attribute__((noinline)) void *middle(int n) { ROOM; void *p = leaf(n * 2); room[n + 1] = 2; return p; }
__attribute__((noinline)) void *outer(int n) { ROOM; void *p = middle(n + 1); room[n + 1] = 2; return p; }
static __thread ucontext_t back, fiber;
static void body(void) { for (int i = 0;; i++) { void *p = outer(i & 7); swapcontext(&fiber, &back); free(p); } }
__attribute__((noinline)) static void *rounds(void *arg) {
    char *m = mmap(0, SIZE + 2 * 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect(m + 4096, SIZE, PROT_READ | PROT_WRITE);
    getcontext(&fiber);
    fiber.uc_stack.ss_sp = m + 4096;
    fiber.uc_stack.ss_size = SIZE;
    makecontext(&fiber, body, 0);
    for (int i = 0; i < 100; i++) { swapcontext(&back, &fiber); free(outer(i & 7)); }
    return arg;
}
int main(void) {
    void *functions[] = {leaf, middle, outer, body, rounds};
    for (int i = 0; i < 5; i++) printf("%lu ", (unsigned long)functions[i]);
    puts("");
    fflush(stdout);
    pthread_t t;
    rounds(0);
    return pthread_create(&t, 0, rounds, 0) || pthread_join(t, 0);
}
"#;

/// Stacks that a program makes for its fibers are walked whole too, though they
/// take several pages, each of which the agent asks the kernel about before it
/// reads it.
#[test]
fn stacks_on_fibers_are_whole() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let dir = std::env::temp_dir().join(format!("mlv-unwind-{}-fibers", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, exe) = (dir.join("fibers.c"), dir.join("fibers"));
    std::fs::write(&src, FIBERS).unwrap();
    if !Command::new("gcc").args(["-O1", "-o"]).arg(&exe).arg(&src).status().is_ok_and(|s| s.success()) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let run = run_with(AgentConfig::default(), &exe, &[], None);
    assert!(run.status.success(), "{}", run.status);
    let f = &run.lines[0];
    // gcc lays the functions out in the order of the source.
    let within = |ret: Option<&u64>, i: usize| ret.is_some_and(|&ret| ret > f[i] && ret < f[i + 1]);
    let blocks: Vec<&Vec<u64>> =
        run.allocations.iter().filter(|(size, _)| (700..720).contains(size)).map(|(_, s)| s).collect();
    let whole = blocks.iter().filter(|s| (0..3).all(|i| within(s.get(i), i))).count();
    let on_fibers = blocks.iter().filter(|s| within(s.get(3), 3)).count();
    assert_eq!((blocks.len(), whole, on_fibers), (400, 400, 200), "blocks, stacks through outer, and from a fiber");
    std::fs::remove_dir_all(&dir).ok();
}

/// A library without frame pointers, in assembly so that its two builds
/// differ only where meant to: plugin_entry calls plugin_mid, which calls
/// plugin_leaf, which allocates 601 to 608 bytes. plugin_mid takes FRAME
/// bytes of stack, given when it is built; its instructions keep their
/// lengths whatever FRAME is, so the address plugin_leaf returns to is the
/// same in both builds, and the rule there is not.
const PLUGIN: &str = r#"
        .text
        .globl plugin_leaf, plugin_mid, plugin_entry
        .type plugin_leaf, %function
        .type plugin_mid, %function
        .type plugin_entry, %function
#if defined(__x86_64__)
plugin_leaf:
        .cfi_startproc
        sub $8, %rsp
        .cfi_def_cfa_offset 16
        add $600, %edi
        movslq %edi, %rdi
        call malloc@PLT
        add $8, %rsp
        .cfi_def_cfa_offset 8
        ret
        .cfi_endproc
plugin_mid:
        .cfi_startproc
        sub $FRAME, %rsp
        .cfi_def_cfa_offset FRAME + 8
        add $1, %edi
        call plugin_leaf@PLT
        add $FRAME, %rsp
        .cfi_def_cfa_offset 8
        ret
        .cfi_endproc
plugin_entry:
        .cfi_startproc
        sub $8, %rsp
        .cfi_def_cfa_offset 16
        call plugin_mid@PLT
        add $8, %rsp
        .cfi_def_cfa_offset 8
        ret
        .cfi_endproc
#elif defined(__aarch64__)
plugin_leaf:
        .cfi_startproc
        str x30, [sp, #-16]!
        .cfi_def_cfa_offset 16
        .cfi_offset 30, -16
        add w0, w0, #600
        sxtw x0, w0
        bl malloc
        ldr x30, [sp], #16
        .cfi_restore 30
        .cfi_def_cfa_offset 0
        ret
        .cfi_endproc
plugin_mid:
        .cfi_startproc
        sub sp, sp, #FRAME
        .cfi_def_cfa_offset FRAME
        str x30, [sp, #FRAME - 16]
        .cfi_offset 30, -16
        add w0, w0, #1
        bl plugin_leaf
        ldr x30, [sp, #FRAME - 16]
        .cfi_restore 30
        add sp, sp, #FRAME
        .cfi_def_cfa_offset 0
        ret
        .cfi_endproc
plugin_entry:
        .cfi_startproc
        str x30, [sp, #-16]!
        .cfi_def_cfa_offset 16
        .cfi_offset 30, -16
        bl plugin_mid
        ldr x30, [sp], #16
        .cfi_restore 30
        .cfi_def_cfa_offset 0
        ret
        .cfi_endproc
#endif
        .section .note.GNU-stack,"",%progbits
"#;

/// A program that opens the library it is given first, allocates through
/// it, closes it, and does the same with the second, printing the
/// addresses of each one's functions.
const OPENS_PLUGIN: &str = r#"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    for (int round = 1; round <= 2 && round < argc; round++) {
        void *h = dlopen(argv[round], RTLD_NOW | RTLD_LOCAL);
        if (!h) { fprintf(stderr, "%s\n", dlerror()); return 1; }
        void *(*entry)(int) = (void *(*)(int))dlsym(h, "plugin_entry");
        void *leaf = dlsym(h, "plugin_leaf"), *mid = dlsym(h, "plugin_mid");
        printf("%lu %lu %lu\n", (unsigned long)leaf, (unsigned long)mid, (unsigned long)entry);
        fflush(stdout);
        void *keep[16] = {0};
        for (int i = 0; i < 100; i++) { free(keep[i & 15]); keep[i & 15] = entry(i & 7); }
        for (int i = 0; i < 16; i++) free(keep[i]);
        if (dlclose(h) != 0) { fprintf(stderr, "dlclose: %s\n", dlerror()); return 2; }
    }
    return 0;
}
"#;

/// A library closed and another build of it opened in its place (where the
/// dynamic loader tends to put it): the rules found for the first are
/// forgotten, and the stacks through the second are whole too. Without the
/// forgetting, the second's plugin_mid would be unwound with the first's
/// frame size, its caller read from the wrong word.
#[test]
fn stacks_through_a_library_closed_and_replaced_are_whole() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let dir = std::env::temp_dir().join(format!("mlv-unwind-{}-plugin", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (lib_src, src, exe) = (dir.join("plugin.S"), dir.join("opens.c"), dir.join("opens"));
    std::fs::write(&lib_src, PLUGIN).unwrap();
    std::fs::write(&src, OPENS_PLUGIN).unwrap();
    // Frames that keep the stack aligned at the call: 16 bytes and 8 for
    // the return address on x86-64, 16 on aarch64.
    #[cfg(target_arch = "x86_64")]
    let frames: [u32; 2] = [24, 40];
    #[cfg(target_arch = "aarch64")]
    let frames: [u32; 2] = [32, 48];
    let lib = |frame: u32| dir.join(format!("plugin-{frame}.so"));
    let built = frames.iter().all(|&frame| {
        Command::new("gcc")
            .args(["-shared", &format!("-DFRAME={frame}"), "-o"])
            .arg(lib(frame))
            .arg(&lib_src)
            .status()
            .is_ok_and(|s| s.success())
    }) && Command::new("gcc")
        .args(["-O2", "-o"])
        .arg(&exe)
        .arg(&src)
        .arg("-ldl")
        .status()
        .is_ok_and(|s| s.success());
    if !built {
        return skip(Need::Gcc, "gcc could not build the libraries and the program");
    }
    let run = run_with(AgentConfig::default(), &exe, &[&lib(frames[0]), &lib(frames[1])], None);
    assert!(run.status.success(), "the program failed: {:?}", run.status);
    assert_eq!(run.lines.len(), 2, "one line per library");
    if run.lines[0] != run.lines[1] {
        eprintln!("the second build was loaded elsewhere: no rule of the first could have been taken for it");
    }
    // A return address lies after its function's start and before the
    // next function.
    let within = |a: u64, f: &[u64], i: usize| {
        let end = f.iter().copied().filter(|&g| g > f[i]).min().unwrap_or(f[i] + 0x40);
        a > f[i] && a < end
    };
    let through: Vec<&Vec<u64>> =
        run.allocations.iter().filter(|(size, _)| (601..=608).contains(size)).map(|(_, s)| s).collect();
    assert_eq!(through.len(), 200, "allocations through the libraries seen");
    for (k, s) in through.iter().enumerate() {
        let f = &run.lines[k / 100];
        let whole = s.len() >= 3 && (0..3).all(|i| within(s[i], f, i));
        assert!(whole, "allocation {k}: plugin_leaf, plugin_mid and plugin_entry expected: {s:x?} for {f:x?}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// As root, attached with eBPF: the same chain, waiting to be attached to
/// before it allocates, with malloc or, for every other block, through the C
/// library's strdup. The kernel walks frame pointers, which this program does
/// not keep, whether or not its C library does; its stacks come with a window
/// of the stack that the reader unwinds with the call frame information of
/// each function. Its first block, of 5000 bytes, comes through `last`, which ends
/// with a call that does not return.
const WAITING_PROGRAM: &str = r#"
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static const char *volatile text = "a text of more than thirty-two bytes, for strdup";
__attribute__((noinline)) void *leaf(int n) {
    void *p = n & 2 ? malloc(32 + n) : strdup(text);
    __asm__ volatile("" : : "r"(p) : "memory");
    return p;
}
__attribute__((noinline)) void *middle(int n) { void *p = leaf(n * 2); __asm__ volatile("" ::: "memory"); return p; }
__attribute__((noinline)) void *outer(int n) { void *p = middle(n + 1); __asm__ volatile("" ::: "memory"); return p; }
static jmp_buf back;
__attribute__((noinline, noreturn)) void leave(void) {
    void *p = malloc(5000);
    __asm__ volatile("" : : "r"(p) : "memory");
    free(p);
    longjmp(back, 1);
}
__attribute__((noinline)) void last(int n) { volatile char room[200]; room[n] = 1; leave(); }
int main(void) {
    void *functions[] = {leaf, middle, outer, last, main};
    for (int i = 0; i < 5; i++) printf("%lu ", (unsigned long)functions[i]);
    puts("");
    fflush(stdout);
    char line[8];
    if (!fgets(line, sizeof line, stdin)) return 1;
    if (!setjmp(back)) last(line[0]);
    void *keep[16] = {0};
    for (int i = 0; i < 200; i++) { free(keep[i & 15]); keep[i & 15] = outer(i & 7); usleep(1000); }
    return 0;
}
"#;

/// The kernel walks one frame more than it keeps: as root, through
/// uprobes, a stack deeper than 16 frames is cut there and says so, and a
/// shorter one is whole.
#[test]
fn as_root_a_stack_deeper_than_the_frames_kept_is_cut_and_says_so() {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let Some((dir, exe)) = deep_program("cut-root") else {
        return skip(Need::Gcc, "gcc could not build the program");
    };
    let block = |depth: &str| -> Vec<(Vec<u64>, bool)> {
        let mut child =
            Command::new(&exe).args([depth, "wait"]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(1 << 16);
        let tracer = mlv_trace::Tracer::start(child.id(), mlv_trace::TraceConfig::default(), tx, None).expect("eBPF");
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), b"go\n").unwrap();
        let (mut stacks, mut used) = (std::collections::HashMap::new(), Vec::new());
        let deadline = Instant::now() + Duration::from_secs(10);
        while used.len() < 10 && Instant::now() < deadline {
            if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(50)) {
                for e in events {
                    match e.body {
                        Body::Stack { id, frames, cut } => drop(stacks.insert(id, (frames, cut))),
                        Body::Alloc { size: 4000, stack, .. } => used.push(stack),
                        _ => {}
                    }
                }
            }
        }
        let _ = child.wait();
        drop(tracer);
        let mut seen: Vec<(Vec<u64>, bool)> = used.iter().filter_map(|s| stacks.get(s).cloned()).collect();
        assert_eq!(seen.len(), 10, "the program's ten blocks");
        seen.dedup();
        seen
    };
    // eBPF keeps 16 frames of a stack.
    let deep = block("40");
    assert_eq!(deep.len(), 1, "one stack: {deep:x?}");
    assert_eq!((deep[0].0.len(), deep[0].1), (16, true));
    let shallow = block("4");
    assert_eq!(shallow.len(), 1, "one stack: {shallow:x?}");
    assert!(!shallow[0].1 && shallow[0].0.len() < 16, "{shallow:x?}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn as_root_stacks_of_code_without_frame_pointers_are_unwound_from_a_window() {
    unwound_from_a_window("dynamic", &[], Need::Gcc);
}

/// Most functions of a static program are the C library's, which keep frame
/// pointers on Ubuntu; the program's own are judged for themselves.
#[test]
fn as_root_stacks_of_a_static_program_without_frame_pointers_are_unwound_too() {
    unwound_from_a_window("static", &["-static"], Need::StaticLibc);
}

/// Builds the WAITING_PROGRAM with `flags`, which takes `need`, and checks
/// the stacks that eBPF gives of its allocations, up to outer.
fn unwound_from_a_window(name: &str, flags: &[&str], need: Need) {
    if !common::is_root() {
        return skip(Need::Root, "eBPF needs root (run the test binary with sudo)");
    }
    let dir = std::env::temp_dir().join(format!("mlv-unwind-root-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, exe) = (dir.join("waiting.c"), dir.join("waiting"));
    std::fs::write(&src, WAITING_PROGRAM).unwrap();
    let mut gcc = Command::new("gcc");
    // Calls that do not return stay in their function, too.
    let whole = "-fno-reorder-blocks-and-partition";
    let built = gcc.args(["-O2", "-fomit-frame-pointer", whole]).args(flags).arg("-o").arg(&exe).arg(&src).status();
    if !built.is_ok_and(|s| s.success()) {
        return skip(need, "gcc could not build the program");
    }
    let mut child = Command::new(&exe).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let f: Vec<u64> = line.split_whitespace().map(|w| w.parse().unwrap()).collect();
    let (last, main) = (f[3], f[4]);
    let f = [f[0], f[1], f[2]];
    let (tx, rx) = std::sync::mpsc::sync_channel(1 << 16);
    let tracer = mlv_trace::Tracer::start(child.id(), mlv_trace::TraceConfig::default(), tx, None).expect("eBPF");
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), b"go\n").unwrap();
    let (mut frames, mut used, mut first) = (std::collections::HashMap::new(), Vec::new(), None);
    let deadline = Instant::now() + Duration::from_secs(10);
    while used.len() < 150 && Instant::now() < deadline {
        if let Ok(Message::Events(events)) = rx.recv_timeout(Duration::from_millis(50)) {
            for e in events {
                match e.body {
                    Body::Stack { id, frames: fr, .. } => drop(frames.insert(id, fr)),
                    Body::Alloc { size: 5000, stack, .. } => first = Some(stack),
                    Body::Alloc { size, stack, .. } if size >= 32 => used.push(stack),
                    _ => {}
                }
            }
        }
    }
    let _ = child.wait();
    drop(tracer);
    // It returns to the end of `last`, where the next function may begin.
    let s = first.and_then(|s| frames.get(&s)).expect("the block of 5000 bytes");
    let ends = |i: usize, f: u64| s.get(i).is_some_and(|a| (f + 1..f + 0x400).contains(a));
    assert!(ends(1, last) && ends(2, main), "through last, at {last:#x}, from main, at {main:#x}: {s:x?}");
    let within = |a: u64, i: usize| a > f[i] && (i == 2 || a < f[i + 1]) && a < f[i] + 0x100;
    let stacks: Vec<Vec<u64>> = used.iter().filter_map(|s| frames.get(s).cloned()).collect();
    // Its own blocks begin in leaf, strdup's one frame before it.
    for (what, first) in [("malloc", 0), ("strdup", 1)] {
        let through: Vec<&Vec<u64>> =
            stacks.iter().filter(|s| s.iter().position(|&a| within(a, 0)) == Some(first)).collect();
        assert!(through.len() >= 50, "{} allocations through leaf with {what}: {stacks:x?}", through.len());
        for s in &through {
            let s = &s[first..];
            assert!(s.len() >= 3 && within(s[1], 1) && within(s[2], 2), "{what}: {s:x?} for {f:x?}");
        }
    }
    std::fs::remove_dir_all(&dir).ok();
}
