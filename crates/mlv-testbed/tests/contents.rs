//! The search for contents on a program that says where it keeps a text: the
//! text is found in its block, live and in a core file of it, and the search
//! leaves the program's memory as it was, as the scans for pointers do. Then
//! through the interface, on a terminal, where `/` names the block by its size
//! and the function that made it.
//!
//! The program is a child of the test, or of memlive, which may read it without
//! root. Needs gcc, and gdb for the core file; without them the tests say they
//! skip and pass.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use mlv_core::leaks::KnownHeap;
use mlv_core::pointers::PointerScanner;
use mlv_core::search::{ContentSearcher, Hit, LeftOut, Pattern};
use mlv_proc::corefile::CoreFile;
use mlv_proc::pointers::ProcessPointers;
use mlv_proc::search::ProcessContents;
use mlv_testkit::{Need, built, skip};

mod common;

/// A process killed and reaped when dropped.
struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The program, once it waits: where its block is, and the block's size.
struct Program {
    child: Reap,
    block: u64,
    size: u64,
}

impl Program {
    fn start(program: &str, args: &[&str]) -> Program {
        let mut command = Command::new(program);
        command.args(args).stdin(Stdio::piped()).stdout(Stdio::piped());
        // SAFETY: a plain system call between fork and exec: gdb is no parent of
        // the program, which Yama asks for.
        unsafe {
            command.pre_exec(|| {
                libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0);
                Ok(())
            })
        };
        let mut child = Reap(command.spawn().expect("starting the program"));
        let mut lines = BufReader::new(child.0.stdout.take().expect("piped")).lines();
        let said = lines.next().expect("it says nothing").expect("reading what it says");
        assert_eq!(lines.next().expect("it stopped").expect("reading what it says"), "ready");
        let words: Vec<&str> = said.split_whitespace().collect();
        let ["user", at, size] = words[..] else { panic!("{said}") };
        let block = u64::from_str_radix(at.trim_start_matches("0x"), 16).expect("an address");
        let program = Program { child, block, size: size.parse().expect("a size") };
        // Once it sleeps, it waits for a line, and touches no more memory.
        let deadline = Instant::now() + Duration::from_secs(60);
        while !program.sleeps() {
            assert!(Instant::now() < deadline, "it does not wait");
            std::thread::sleep(Duration::from_millis(1));
        }
        program
    }

    fn sleeps(&self) -> bool {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", self.pid())).unwrap();
        stat.rsplit(") ").next().is_some_and(|rest| rest.starts_with('S'))
    }

    fn pid(&self) -> u32 {
        self.child.0.id()
    }

    /// What it has in RAM, by kind, and its page tables, in KiB.
    fn uses(&self) -> Vec<String> {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.pid())).unwrap();
        let kept = ["VmRSS", "RssAnon", "RssFile", "RssShmem", "VmSwap", "VmPTE"];
        status.lines().filter(|l| kept.iter().any(|k| l.starts_with(k))).map(String::from).collect()
    }
}

/// Every step of a search, put together.
fn all(search: &dyn ContentSearcher, typed: &str) -> (Vec<Hit>, u64, LeftOut) {
    let what = Pattern::parse(typed).unwrap().unwrap();
    let (mut from, mut hits, mut read, mut left_out) = (0, Vec::new(), 0, LeftOut::default());
    loop {
        let step = search.look(&what, from, 1000).unwrap();
        hits.extend(step.hits);
        read += step.read;
        left_out += step.left_out;
        match step.next {
            Some(next) => from = next,
            None => return (hits, read, left_out),
        }
    }
}

/// The contents of the block, each in its one place.
fn held(p: &Program) -> [(&'static str, Hit); 4] {
    [
        ("\"user=\"", Hit { at: p.block + 16, len: 5 }),
        ("x:75736572 3d64656d6f00", Hit { at: p.block + 16, len: 10 }),
        ("=0x1122334455", Hit { at: p.block, len: 8 }),
        ("=1234.5", Hit { at: p.block + 8, len: 8 }),
    ]
}

/// A text, bytes, a number and a double are found in the block that holds them,
/// and nowhere else; and what the program has in RAM is then what it was,
/// though it has memory mapped that it never touched.
#[test]
fn contents_are_found_and_the_program_s_memory_stays_as_it_was() {
    let Some(program) = built!("MLV_CONTENTS") else { return };
    let p = Program::start(program, &[]);
    let before = p.uses();
    assert_eq!(before.len(), 6, "{before:?}");
    for (typed, hit) in held(&p) {
        let (hits, read, _) = all(&ProcessContents::new(p.pid()), typed);
        assert_eq!(hits, [hit], "{typed}");
        assert!(read > 0 && read < 64 << 20, "{read} bytes were read, some of them never touched");
    }
    assert_eq!(p.uses(), before);
}

/// So do the scans for pointers, `p` and `R`, with the program stopped. Reading
/// shared memory that nobody touched would make the kernel allocate it.
#[test]
fn scans_for_pointers_leave_the_memory_as_it_was() {
    let Some(program) = built!("MLV_CONTENTS") else { return };
    let p = Program::start(program, &[]);
    let before = p.uses();
    let scanner = ProcessPointers::new(p.pid());
    let end = p.block + p.size;
    let found = scanner.who_points(p.block, end, 1000).expect("a scan");
    assert!(found.hits.iter().any(|h| h.value == p.block), "{found:x?}");
    assert_eq!((found.late, found.left_out, found.more), (0, LeftOut::default(), false));
    let r = scanner.reachability(&KnownHeap::from(vec![(p.block, end)]), None).expect("a leak scan");
    assert_eq!((r.reachable, r.left_out), (1, LeftOut::default()));
    assert_eq!(p.uses(), before);
    assert!(r.root_bytes < 8 << 20, "{} bytes were read, some of them never touched", r.root_bytes);
}

/// The same in a core file of it.
#[test]
fn contents_are_found_in_a_core_file() {
    let Some(program) = built!("MLV_CONTENTS") else { return };
    let p = Program::start(program, &[]);
    let dir = Dir::new("file");
    let Some(file) = gcore(p.pid(), &dir) else { return };
    let core = CoreFile::open(&file).expect("opening the core file");
    for (typed, hit) in held(&p) {
        assert_eq!(all(&core.contents(), typed).0, [hit], "{typed}");
    }
}

/// `/` on a terminal: in a program memlive started, and the same through
/// `memlive serve`, the text's block is named by its size and the function that
/// made it; in a core file of the program, by the size the heap gives it.
#[test]
fn the_interface_names_the_block() {
    let Some(program) = built!("MLV_CONTENTS") else { return };
    let memlive = common::memlive();
    let dir = Dir::new("named");
    let socket = dir.0.join("serve.sock");
    let mut serve = Command::new(&memlive);
    serve.arg("serve").arg("--socket").arg(&socket).args(["--", program]);
    // Under sudo it would write the socket as the user, who may not write to a
    // directory of root's.
    for var in ["SUDO_UID", "SUDO_GID", "PKEXEC_UID", "DOAS_USER"] {
        serve.env_remove(var);
    }
    let mut serve = Reap(serve.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(60);
    while !socket.exists() {
        assert!(serve.0.try_wait().unwrap().is_none() && Instant::now() < deadline, "serve does not listen");
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut run = Command::new(&memlive);
    run.args(["run", "--no-dvr", "--", program]);
    let mut view = Command::new(&memlive);
    view.args(["view", "--no-dvr"]).arg(&socket);
    for mut command in [run, view] {
        let mut live = Session::start(&mut command);
        // The first block is keep_user's, then come those of what it prints.
        live.wait_for("its blocks", |screen| screen.contains("LIVE") && screen.contains(" blocks"));
        live.look_for("\"user=demo\"");
        live.wait_for("the text", |screen| screen.contains("match 1 of 1 for \"user=demo\": 0x"));
        live.says_again(" 48 B keep_user +0x10 (n, N: next, previous)");
        live.leave();
    }
    assert!(serve.0.wait().unwrap().success(), "serve ends with its last viewer");

    let p = Program::start(program, &[]);
    let Some(file) = gcore(p.pid(), &dir) else { return };
    let mut core = Session::start(Command::new(&memlive).arg("core").arg(&file));
    core.wait_for("the heap walked", |screen| screen.contains("the heap has "));
    core.look_for("\"user=demo\"");
    let place = format!("match 1 of 1 for \"user=demo\": {:#x} ", p.block + 16);
    let found = core.wait_for("the text", |screen| screen.contains(&place));
    // glibc's chunk for it has room for 8 bytes more. What was left out is said
    // behind it, as on 64-bit ARM: the libraries have gaps there that nobody can
    // read, and gdb's file says only that it does not hold them.
    assert!(found.contains(&format!("{place}{} B block +0x10", p.size + 8)), "{found}");
    core.leave();
}

/// A directory of the test's own, removed with what is in it.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-contents-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("making a directory");
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The core file `gcore` writes of the program; `None` once the test skipped
/// for want of it.
fn gcore(pid: u32, dir: &Dir) -> Option<PathBuf> {
    let mut gcore = Command::new("gcore");
    let Ok(out) = gcore.arg("-o").arg(dir.0.join("core")).arg(pid.to_string()).stdin(Stdio::null()).output() else {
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

const ROWS: usize = 44;
const COLUMNS: usize = 160;

/// memlive on a terminal of its own, killed when dropped.
struct Session {
    memlive: Reap,
    terminal: File,
    screen: Screen,
}

impl Session {
    fn start(command: &mut Command) -> Session {
        let (mut master, mut slave) = (0, 0);
        let size = libc::winsize { ws_row: ROWS as u16, ws_col: COLUMNS as u16, ws_xpixel: 0, ws_ypixel: 0 };
        // SAFETY: valid out-pointers; the descriptors are owned below. Both
        // close on exec: the slave becomes memlive's standard streams through
        // dup2, which clears the flag on them.
        let (terminal, slave) = unsafe {
            assert_eq!(libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), &size), 0);
            libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK);
            libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
            (File::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
        };
        command
            .env("MEMLIVE_GRAPHICS", "off")
            .env("TERM", "xterm-256color")
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave));
        // SAFETY: only system calls between fork and exec.
        unsafe {
            command.pre_exec(|| {
                // Its own session, the terminal its controlling one.
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let memlive = Reap(command.spawn().expect("starting memlive"));
        Session { memlive, terminal, screen: Screen::default() }
    }

    fn read(&mut self) {
        let mut buf = [0u8; 65536];
        while let Ok(n @ 1..) = self.terminal.read(&mut buf) {
            self.screen.take(&buf[..n]);
        }
    }

    /// Waits for `what`, which `shown` tells on the screen, and returns the
    /// screen.
    fn wait_for(&mut self, what: &str, shown: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            self.read();
            let screen = self.screen.text();
            if shown(&screen) {
                return screen;
            }
            let ended = self.memlive.0.try_wait().unwrap();
            assert!(ended.is_none() && Instant::now() < deadline, "{what} never came, {ended:?}:\n{screen}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn look_for(&mut self, typed: &str) {
        self.terminal.write_all(format!("/{typed}\r").as_bytes()).unwrap();
    }

    /// Presses `n`, which says again where the match is, until that says `what`:
    /// a function is named a moment after memlive first sees it.
    fn says_again(&mut self, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !self.screen.text().contains(what) {
            assert!(Instant::now() < deadline, "never said {what:?}:\n{}", self.screen.text());
            self.terminal.write_all(b"n").unwrap();
            std::thread::sleep(Duration::from_millis(100));
            self.read();
        }
    }

    fn leave(mut self) {
        self.terminal.write_all(b"q").unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.memlive.0.try_wait().unwrap().is_none() {
            self.read();
            assert!(Instant::now() < deadline, "memlive did not leave");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// What a terminal shows: memlive draws only what changed since the last frame,
/// so a line comes in pieces.
#[derive(Default)]
struct Screen {
    cells: Vec<Vec<char>>,
    at: (usize, usize),
    /// What came last of a sequence or a character that is not whole yet.
    rest: Vec<u8>,
}

impl Screen {
    fn take(&mut self, bytes: &[u8]) {
        self.rest.extend_from_slice(bytes);
        let bytes = std::mem::take(&mut self.rest);
        let whole = match std::str::from_utf8(&bytes) {
            Ok(_) => bytes.len(),
            Err(e) => e.valid_up_to(),
        };
        let text = std::str::from_utf8(&bytes[..whole]).expect("valid up to there");
        let mut chars = text.char_indices();
        while let Some((i, c)) = chars.next() {
            if c != '\x1b' {
                self.put(c);
                continue;
            }
            // A control sequence: parameters, then a letter that says what it
            // does. Of the others, a title for one, nothing is shown.
            let rest = &text[i + 1..];
            let Some(len) = (match rest.chars().next() {
                Some('[') => rest[1..].find(|c: char| ('@'..='~').contains(&c)).map(|end| end + 2),
                Some(']') => rest.find('\x07').map(|end| end + 1).or(rest.find("\x1b\\").map(|end| end + 2)),
                Some('P' | '_') => rest.find("\x1b\\").map(|end| end + 2),
                Some(_) => Some(1),
                None => None,
            }) else {
                self.rest = bytes[i..].to_vec();
                return;
            };
            self.control(&rest[..len]);
            while chars.offset() < i + 1 + len {
                chars.next();
            }
        }
        self.rest = bytes[whole..].to_vec();
    }

    fn control(&mut self, sequence: &str) {
        if let Some(place) = sequence.strip_prefix('[').and_then(|s| s.strip_suffix('H')) {
            let (row, column) = place.split_once(';').unwrap_or((place, "1"));
            self.at = [row, column].map(|n| n.parse::<usize>().unwrap_or(1).max(1) - 1).into();
        } else if sequence.ends_with('J') {
            self.cells.clear();
        }
    }

    fn put(&mut self, c: char) {
        if c.is_control() {
            return;
        }
        let (row, column) = self.at;
        self.cells.resize(self.cells.len().max(row + 1), vec![' '; COLUMNS]);
        if let Some(cell) = self.cells[row].get_mut(column) {
            *cell = c;
        }
        self.at.1 += 1;
    }

    fn text(&self) -> String {
        self.cells.iter().map(|row| row.iter().collect::<String>() + "\n").collect()
    }
}
