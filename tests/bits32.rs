//! A 32-bit program: memlive shows its map, which it reads in /proc, and says once
//! that it does not trace the allocations. Nothing of it is probed as root either,
//! where the registers of a call hold anything but its arguments.
#![cfg(feature = "collect")]

use std::io::{BufRead, BufReader, PipeReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::Duration;

use mlv_core::{Body, Source};
use mlv_format::{Player, Reader};
use mlv_proc::stop::Stopped;
use mlv_testkit::{Need, is_root, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// What memlive says of it.
const SAID: &str = "this is a 32-bit program, for which memlive only shows the map and what is in RAM";

/// The size of the mapping that the program makes.
const REGION: u64 = 3 << 20;

/// Once it has a line of input, it allocates and frees, maps a region and writes to
/// it, and says so. With the next line, it executes the program `next` in its
/// directory. It ends if there is none, and with its input. It has no C library, which
/// few machines have for 32-bit programs: malloc and free are its own, under the names
/// by which memlive looks for them.
const PROGRAM: &str = r#"
static int call(int number, int a, int b, int c) {
    int result;
    __asm__ volatile("int $0x80" : "=a"(result) : "a"(number), "b"(a), "c"(b), "d"(c) : "memory");
    return result;
}
static char pool[1 << 16];
static unsigned used;
__attribute__((noinline)) void *malloc(unsigned size) {
    void *block = pool + used;
    used += (size + 15) & ~15u;
    return block;
}
__attribute__((noinline)) void free(void *block) { __asm__ volatile("" : : "r"(block) : "memory"); }
void _start(void) {
    char c;
    call(4, 1, (int)"runs\n", 5);
    call(3, 0, (int)&c, 1);
    for (int i = 0; i < 100; i++) free(malloc(100 + i));
    int region[6] = {0, 3 << 20, 3, 0x22, -1, 0};
    char *memory = (char *)call(90, (int)region, 0, 0);
    for (int at = 0; at < 3 << 20; at += 4096) memory[at] = 1;
    call(4, 1, (int)"done\n", 5);
    char *next[] = {"next", 0};
    if (call(3, 0, (int)&c, 1) > 0) call(11, (int)next[0], (int)next, 0);
    call(1, 0, 0, 0);
}
"#;

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-bits32-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }

    /// The program, built here; `None` once the test skips.
    fn program(&self) -> Option<PathBuf> {
        if !cfg!(target_arch = "x86_64") {
            skip(Need::Platform, "gcc only builds 32-bit programs beside 64-bit ones for x86");
            return None;
        }
        let (source, exe) = (self.0.join("bits32.c"), self.0.join("bits32"));
        std::fs::write(&source, PROGRAM).unwrap();
        let options = "-m32 -O1 -static -no-pie -fno-pic -ffreestanding -nostdlib -fno-stack-protector -o";
        let built = Command::new("gcc").args(options.split(' ')).args([&exe, &source]).status();
        if !built.is_ok_and(|status| status.success()) {
            skip(Need::Gcc, "gcc could not build a 32-bit program");
            return None;
        }
        // Without its code for them, the kernel executes no 32-bit program.
        match Command::new(&exe).stdin(Stdio::null()).stdout(Stdio::null()).status() {
            Ok(status) if status.success() => Some(exe),
            other => {
                skip(Need::Kernel, format!("the kernel does not run 32-bit programs: {other:?}"));
                None
            }
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A process with a pipe for its input and one for all that it prints, killed when
/// dropped.
struct Running {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<PipeReader>,
}

impl Running {
    fn start(mut command: Command) -> Running {
        let (output, prints) = std::io::pipe().unwrap();
        command.stdin(Stdio::piped()).stdout(prints.try_clone().unwrap()).stderr(prints);
        let mut child = command.spawn().unwrap();
        let input = child.stdin.take();
        Running { child, input, output: BufReader::new(output) }
    }

    /// Waits until it has printed a line with `part`, and gives what it printed until
    /// then.
    fn until(&mut self, part: &str) -> String {
        let mut printed = String::new();
        while !printed.contains(part) {
            let read = self.output.read_line(&mut printed).unwrap();
            assert!(read > 0, "it ended without {part:?}: {printed}");
        }
        printed
    }

    fn tell(&mut self, line: &str) {
        writeln!(self.input.as_mut().unwrap(), "{line}").unwrap();
    }

    /// Waits for its end, and gives what it printed since.
    fn end(mut self) -> String {
        drop(self.input.take());
        let mut said = String::new();
        self.output.read_to_string(&mut said).unwrap();
        assert!(self.child.wait().unwrap().success(), "{said}");
        said
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn memlive(arguments: &[&str]) -> Command {
    let mut command = Command::new(MEMLIVE);
    command.args(arguments);
    // As root, memlive writes its files as the user who ran sudo, who may not write
    // here.
    for variable in ["SUDO_UID", "SUDO_GID", "PKEXEC_UID", "DOAS_USER"] {
        command.env_remove(variable);
    }
    command
}

/// What a recording has of one program, until it executes the next.
#[derive(Debug, Default)]
struct Recorded {
    /// How many allocations and frees.
    blocks: u64,
    /// Whether the program mapped its region.
    region: bool,
    warnings: String,
    /// How changes were collected at the end.
    method: String,
    /// How much a look at /proc found that eBPF should have told.
    drift: u64,
}

impl Recorded {
    /// Of each program that the process ran, in order.
    fn read(path: &Path) -> Vec<Recorded> {
        let mut player = Player::new(Reader::open(path).unwrap_or_else(|e| panic!("{e:#}")));
        let mut programs = vec![Recorded::default()];
        player
            .for_each_event(|event| {
                // The next look at /proc tells of it once more.
                if matches!(event.body, Body::Exec { .. }) && event.src == Source::Ebpf {
                    programs.push(Recorded::default());
                }
                let found = programs.last_mut().unwrap();
                match &event.body {
                    Body::Alloc { .. } | Body::Free { .. } | Body::Realloc { .. } => found.blocks += 1,
                    Body::Map { vma, .. } => found.region |= vma.end - vma.start == REGION,
                    Body::Warning { text, .. } => found.warnings += &format!("{text}\n"),
                    Body::Collection { method } => found.method = method.to_string(),
                    Body::Synced { drift_bytes, .. } => found.drift += drift_bytes,
                    _ => {}
                }
            })
            .unwrap();
        programs
    }

    /// That memlive saw the region alone, looking at /proc often, and said once why.
    fn check(&self) {
        assert!(self.blocks == 0 && self.region && self.drift == 0, "{self:?}");
        assert_eq!(times(&self.warnings), 1, "{self:?}");
        assert!(self.method.ends_with("/proc, read 10 times per second (32-bit program)"), "{self:?}");
    }
}

/// How often `text` says that the program has 32 bits.
fn times(text: &str) -> usize {
    text.matches(SAID).count()
}

#[test]
fn a_running_32_bit_program_is_shown_without_its_allocations() {
    let dir = Dir::new("attach");
    let Some(exe) = dir.program() else { return };
    let mut program = Running::start(Command::new(&exe));
    program.until("runs\n");
    let pid = program.child.id().to_string();

    let checked = Running::start(memlive(&["doctor", &pid])).end();
    assert_eq!(times(&checked), 1, "{checked}");
    assert!(checked.contains(&format!("not traced: {SAID}")), "{checked}");

    let file = dir.0.join("attach.mlvr");
    let mut recorder =
        Running::start(memlive(&["record", "-p", &pid, "--duration", "2s", "-o", file.to_str().unwrap()]));
    let mut said = recorder.until("recording pid");
    program.tell("");
    program.until("done\n");
    said += &recorder.end();
    assert_eq!(times(&said), 1, "{said}");
    Recorded::read(&file)[0].check();

    let Err(why) = Stopped::all(program.child.id(), Duration::from_secs(1)) else { panic!("its threads were stopped") };
    assert!(why.to_string().contains("32-bit"), "{why:#}");
    program.end();
}

/// The library of the agent is not named to its loader, which would say that it cannot
/// load it.
#[test]
fn a_32_bit_program_is_started_without_the_agent() {
    let dir = Dir::new("run");
    let Some(exe) = dir.program() else { return };
    let file = dir.0.join("run.mlvr");
    let program = exe.to_str().unwrap();
    let mut recorder = Running::start(memlive(&["record", "-o", file.to_str().unwrap(), "--", program]));
    let mut said = recorder.until("runs\n");
    let mut processes = std::fs::read_dir("/proc").unwrap().map(|entry| entry.unwrap().path());
    let process = processes.find(|p| std::fs::read_link(p.join("exe")).is_ok_and(|runs| runs == exe));
    let environment = std::fs::read(process.expect("the program runs").join("environ")).unwrap();
    assert!(!String::from_utf8_lossy(&environment).contains("MEMLIVE_AGENT"));
    recorder.tell("");
    said += &recorder.until("done\n");
    // Until the next look at /proc.
    std::thread::sleep(Duration::from_millis(500));
    said += &recorder.end();
    assert_eq!(times(&said), 1, "{said}");
    Recorded::read(&file)[0].check();
}

/// A traced program can execute a 32-bit one. As root, the kernel then tells of no
/// changes any more, and memlive looks at /proc as often as without eBPF, until that
/// executes a 64-bit one.
#[test]
fn a_32_bit_program_that_another_executes_is_not_probed() {
    if !is_root() {
        return skip(Need::Root, "only root has eBPF");
    }
    let dir = Dir::new("exec");
    let Some(exe) = dir.program() else { return };
    std::os::unix::fs::symlink("/bin/sh", dir.0.join("next")).unwrap();
    let file = dir.0.join("exec.mlvr");
    let shell = format!("exec {}", exe.display());
    let mut command = memlive(&["record", "--alloc-via", "uprobes", "-o", file.to_str().unwrap()]);
    command.args(["--", "sh", "-c", &shell]).current_dir(&dir.0);
    let mut recorder = Running::start(command);
    recorder.until("runs\n");
    // Until the next look at /proc, which are two seconds apart beside eBPF.
    std::thread::sleep(Duration::from_millis(2500));
    recorder.tell("");
    recorder.until("done\n");
    std::thread::sleep(Duration::from_millis(500));
    recorder.tell("");
    recorder.tell("echo again");
    recorder.until("again\n");
    std::thread::sleep(Duration::from_millis(500));
    recorder.end();
    let programs = Recorded::read(&file);
    let [first, middle, last] = &programs[..] else { panic!("{programs:?}") };
    middle.check();
    assert!(first.method.starts_with("eBPF + ") && last.method == first.method, "{programs:?}");
    assert!(last.blocks > 0 && last.drift == 0, "{last:?}");
}
