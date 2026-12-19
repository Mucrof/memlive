//! What a recording knows of the pages of memory the program maps while it
//! is recorded: that all of them are in RAM. Also where a scan found them
//! before the poller read of the mapping, and where the program mapped memory
//! again, or gave its pages back, and had written them all by the next scan:
//! what that scan finds is what the last one found, while the model lost the
//! pages in between. And that the recording ends with the mappings the program
//! has, where the C library changed one again in the moment after the program
//! did. The program (`maps_anew.c` of mlv-testkit) does each a few times; its
//! recording is replayed to the end. As root, eBPF follows the
//! program; without, the agent in a program memlive starts, or polling. The
//! same where a shell that memlive started executes the program, as a script
//! that ends in `exec` does: the program's memory is then not the shell's.
#![cfg(feature = "collect")]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use mlv_core::pages::PAGE_SIZE;
use mlv_testkit::programs;

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

const BASE: u64 = 0x10_0000_0000;

/// The program's regions of 64 KiB, in address order: 8 times one mapped
/// before it says "ready", then changed, with one mapped since behind it;
/// then one unmapped and mapped again.
fn regions() -> impl Iterator<Item = (u64, u64)> {
    let pairs = (0..8).flat_map(|i| [0, 0x20000].map(|behind| BASE + (i << 24) + behind));
    pairs.chain([BASE + (8 << 24)]).map(|at| (at, at + 0x10000))
}

/// A region it maps and unmaps again.
const GONE: u64 = BASE + (9 << 24);

/// A process killed and reaped when dropped.
struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `memlive record` into `out`, which prints to its stderr, a pipe. Without
/// sudo's variables, so that the recording is root's, in a directory root
/// made.
fn record(out: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(["record", "-o"]).arg(out).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    for var in ["SUDO_UID", "SUDO_GID", "PKEXEC_UID", "DOAS_USER"] {
        cmd.env_remove(var);
    }
    cmd
}

/// The lines `stream` carries, as they come.
fn lines(stream: impl Read + Send + 'static) -> Receiver<String> {
    let (tx, rx) = channel();
    std::thread::spawn(move || BufReader::new(stream).lines().map_while(Result::ok).try_for_each(|l| tx.send(l)));
    rx
}

/// Waits for a line that begins with `word`, for a minute at most.
fn wait_for(lines: &Receiver<String>, word: &str) {
    let mut before = Vec::new();
    loop {
        match lines.recv_timeout(Duration::from_secs(60)) {
            Ok(line) if line.starts_with(word) => return,
            Ok(line) => before.push(line),
            Err(e) => panic!("no line begins with {word:?} ({e}): {before:#?}"),
        }
    }
}

/// What the recording at `path` has wrong at its end: the regions whose pages
/// it does not know to be in RAM, every one, with where each starts, how many
/// of its pages are known, and how many in RAM; and the one that is gone.
fn lost(path: &Path) -> Vec<String> {
    let mut player = mlv_format::Player::new(mlv_format::Reader::open(path).expect("opening the recording"));
    player.seek_index(player.total_events()).expect("replaying to the end");
    let pages =
        regions().map(|(start, end)| (start, (end - start) / PAGE_SIZE, player.model().residency().counts(start, end)));
    let lost = pages.filter(|(_, all, c)| (c.known, c.present) != (*all, *all));
    let lost = lost.map(|(start, all, c)| format!("{start:#x}: {} known, {} in RAM of {all}", c.known, c.present));
    lost.chain(player.model().vma_at(GONE).map(|_| format!("{GONE:#x}: mapped"))).collect()
}

/// Records the program, started before, with `args`: its regions lost.
fn attached(args: &[&str], out: &Path, exe: &str) -> Vec<String> {
    let mut program = Reap(Command::new(exe).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap());
    let said = lines(program.0.stdout.take().unwrap());
    wait_for(&said, "ready");
    let pid = program.0.id().to_string();
    let mut memlive = Reap(record(out, &[&["-p", &pid], args].concat()).spawn().unwrap());
    let printed = lines(memlive.0.stderr.take().unwrap());
    wait_for(&printed, "recording pid");
    // The first scans, of all the program has.
    std::thread::sleep(Duration::from_secs(1));
    let mut input = program.0.stdin.take().unwrap();
    input.write_all(b"go\n").unwrap();
    wait_for(&said, "done");
    // The program ends with its input, and the recording with it.
    drop(input);
    wait_for(&printed, "recorded");
    assert!(memlive.0.wait().unwrap().success());
    lost(out)
}

#[test]
fn pages_of_memory_mapped_anew_are_known() {
    let Some(exe) = programs::maps_anew() else { return };
    let dir = std::env::temp_dir().join(format!("memlive-pages-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let none = Vec::<String>::new();
    assert_eq!(attached(&["--via", "poll", "--alloc", "off"], &dir.join("polled.mlvr"), exe), none, "polled");
    assert_eq!(attached(&[], &dir.join("attached.mlvr"), exe), none, "attached");
    let out = dir.join("started.mlvr");
    let memlive = record(&out, &["--", exe]).output().unwrap();
    assert!(memlive.status.success(), "{}", String::from_utf8_lossy(&memlive.stderr));
    assert_eq!(lost(&out), none, "started by memlive");
    let out = dir.join("executed.mlvr");
    let memlive = record(&out, &["--", "sh", "-c", "sleep 0.2; exec \"$0\"", exe]).output().unwrap();
    assert!(memlive.status.success(), "{}", String::from_utf8_lossy(&memlive.stderr));
    assert_eq!(lost(&out), none, "executed by a shell");
    let _ = std::fs::remove_dir_all(&dir);
}
