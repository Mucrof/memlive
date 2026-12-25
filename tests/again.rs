//! `Ctrl+R` in `memlive run`: the program is ended and started again, and the user
//! stays where they are. The programs here write down when they start and end, and hold a
//! lock while they run, as others hold a port.
#![cfg(feature = "collect")]

use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use mlv_core::Body;
use mlv_format::{Player, Reader};
use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, is_root, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// How long something may take to show.
const PATIENCE: Duration = Duration::from_secs(40);

const CTRL_R: &[u8] = b"\x12";
const QUESTION: &str = "prog is still running. End it and start it again? y yes n no";

/// Runs until it is told to end.
const WAITS: &str = r#"#!/bin/bash
exec 9>>"$0.lock"
flock -n 9 || echo "two at once" >>"$0.said"
echo "starts $$" >>"$0.said"
echo "$$ in $PWD with $*"
trap 'echo "ends $$" >>"$0.said"; exit 0' TERM
[ -p "$0.wait" ] || mkfifo "$0.wait"
while :; do read -r <>"$0.wait"; done
"#;

/// As `WAITS`, but does not end when it is told to.
fn stays() -> String {
    WAITS.replace("echo \"ends $$\" >>\"$0.said\"; exit 0", "")
}

/// As `WAITS`, but takes its own file away at the end, and has the signal end it after all.
fn vanishes() -> String {
    WAITS.replace("exit 0", "rm \"$0\"; trap - TERM; kill $$")
}

/// A directory of the test's own, with the program in it. Anyone may write in it and
/// remove files: a memlive that runs as root starts the program as the user who ran sudo.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Dir {
    fn new(what: &str, program: &str) -> Dir {
        let dir = Dir(std::env::temp_dir().join(format!("memlive-again-{what}-{}", std::process::id())));
        let _ = fs::remove_dir_all(&dir.0);
        for (mode, path) in [("-m777", dir.0.clone()), ("-m1777", dir.path("run"))] {
            Command::new("mkdir").arg(mode).arg(path).status().unwrap();
        }
        dir.write(program);
        dir
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Writes the program, as a compiler does: into a new file. Another process does it:
    /// one that a test beside this one starts could inherit the open file, and the
    /// program could not be executed as long as that has it.
    fn write(&self, program: &str) {
        fs::write(self.path("text"), program).unwrap();
        let mut install = Command::new("install");
        install.arg("-m755").args([self.path("text"), self.path("prog")]);
        assert!(install.status().unwrap().success());
    }

    fn remove(&self) {
        fs::remove_file(self.path("prog")).unwrap();
    }

    /// What the runs of the program wrote down.
    fn said(&self) -> String {
        fs::read_to_string(self.path("prog.said")).unwrap_or_default()
    }

    /// The process IDs of the runs that said that they start.
    fn runs(&self) -> Vec<u32> {
        self.said().lines().filter_map(|line| line.strip_prefix("starts ")?.parse().ok()).collect()
    }

    /// Whether `runs` came one after the other, each once the one before had ended.
    fn has_only(&self, runs: &[u32]) -> bool {
        self.said() == runs.iter().map(|pid| format!("starts {pid}\nends {pid}\n")).collect::<String>()
    }

    /// The names of the files in the directory `name`, sorted.
    fn files(&self, name: &str) -> Vec<String> {
        let files = fs::read_dir(self.path(name)).unwrap();
        let mut names: Vec<String> = files.map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    /// `memlive run OPTIONS -- ./prog one two`, in a terminal that is its controlling
    /// one, as in a window of its own.
    fn run(&self, options: &[&str]) -> Session<'_> {
        let mut cmd = Command::new(MEMLIVE);
        cmd.arg("run").args(options).args(["--", "./prog", "one", "two"]).current_dir(&self.0);
        cmd.env("TERM", "xterm-256color").env("MEMLIVE_GRAPHICS", "off");
        cmd.env("XDG_RUNTIME_DIR", self.path("run")).env("TMPDIR", self.path("run"));
        cmd.env("DEBUGINFOD_CACHE_PATH", self.path("debug"));
        // malloc then keeps next to nothing of what memlive has freed.
        cmd.env("GLIBC_TUNABLES", "glibc.malloc.trim_threshold=131072");
        // SAFETY: only system calls between fork and exec.
        unsafe {
            cmd.pre_exec(|| match libc::setsid() >= 0 && libc::ioctl(0, libc::TIOCSCTTY, 0) >= 0 {
                true => Ok(()),
                false => Err(std::io::Error::last_os_error()),
            })
        };
        Session { dir: self, terminal: Terminal::start(&mut cmd, (80, 24), PATIENCE) }
    }
}

struct Session<'a> {
    dir: &'a Dir,
    terminal: Terminal,
}

impl Session<'_> {
    fn press(&mut self, keys: &str) {
        self.terminal.write(keys.as_bytes());
    }

    /// Waits for `text` on the screen, where it can go on in the next line.
    fn shows(&mut self, text: &str) {
        self.terminal.until(text, |screen| in_one_line(&screen.text()).contains(text));
    }

    /// Waits until the program was started `n` times. The process ID of the last one.
    fn has_run(&mut self, n: usize) -> u32 {
        let dir = self.dir;
        self.terminal.until(&format!("the program running for the {n}. time"), |_| dir.runs().len() >= n);
        let runs = dir.runs();
        assert_eq!(runs.len(), n, "{}", dir.said());
        runs[n - 1]
    }

    /// Ends the program and has it started again, for the `n`. time. Its process ID.
    fn restarts(&mut self, n: usize) -> u32 {
        self.terminal.write(CTRL_R);
        self.shows(QUESTION);
        self.press("y");
        self.has_restarted(n)
    }

    /// As `has_run`, once memlive says that it has started the program again. It says so
    /// for a few seconds only, and the program can take longer to begin.
    fn has_restarted(&mut self, n: usize) -> u32 {
        const SAYS: &str = "started prog again, as process ";
        self.shows(SAYS);
        let text = in_one_line(&self.terminal.screen.text());
        let (_, said) = text.split_once(SAYS).unwrap();
        let pid = self.has_run(n);
        assert!(said.starts_with(&pid.to_string()), "process {pid}, not {said}");
        pid
    }

    /// The line of the screen that has `text`, once there is one.
    fn line(&mut self, text: &str) -> String {
        self.shows(text);
        let screen = self.terminal.screen.text();
        screen.lines().find(|line| line.contains(text)).unwrap().to_string()
    }

    /// Quits. What memlive then wrote below what the terminal had before.
    fn quits(mut self) -> String {
        self.press("q");
        self.ends()
    }

    /// Waits for memlive to end as when the user quits, with the terminal given back. What
    /// it wrote after that.
    fn ends(mut self) -> String {
        self.terminal.ends();
        let written = String::from_utf8_lossy(&self.terminal.written).into_owned();
        assert_eq!(written.matches("\x1b[?1049h").count(), 1, "the terminal was given back in between");
        let (_, after) = written.split_once("\x1b[?1049l").expect("the terminal is given back");
        println!("{after}");
        after.to_string()
    }
}

/// `text` without its line breaks.
fn in_one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether process `pid` runs: neither gone nor a zombie.
fn runs(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|s| s.rsplit_once(')').is_some_and(|(_, rest)| !rest.trim_start().starts_with(['Z', 'X'])))
}

fn kill(pid: u32, signal: i32) {
    // SAFETY: a plain system call.
    assert_eq!(unsafe { libc::kill(pid as i32, signal) }, 0, "process {pid}");
}

fn wait_until(what: &str, is: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !is() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Where the heap of process `pid` starts.
fn heap(pid: u32) -> u64 {
    let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let line = maps.lines().find(|line| line.ends_with("[heap]")).expect("the program has a heap");
    u64::from_str_radix(line.split('-').next().unwrap(), 16).unwrap()
}

/// The address at the cursor, which is in the heap, once it is.
fn cursor(session: &mut Session) -> u64 {
    let line = session.line(" · [heap] · ");
    let hex = line.trim_start().strip_prefix("0x").and_then(|line| line.split(' ').next());
    u64::from_str_radix(hex.unwrap_or_else(|| panic!("no address in {line:?}")), 16).unwrap()
}

/// The runs follow one another, with the same arguments and in the same directory. The
/// user stays in the same tab, and the map has the same zoom and color, with the cursor
/// at the same place in the heap. Each run has a recording of its own.
#[test]
fn the_next_run_starts_after_the_last_and_the_view_stays() {
    // It ends as su, which has root's rights. The agent cannot be in that, and memlive
    // warns of it.
    let program = WAITS.replace("exit 0", "exec su --help >/dev/null");
    let dir = Dir::new("view", &program);
    let mut s = dir.run(&["--record", "s.mlvr", "--program-output", "out", "--log", "log"]);
    let mut pids = vec![s.has_run(1)];
    // The heap's fourth kibibyte, colored by permissions.
    s.shows("███ heap");
    s.press("gheap\r=1K\rclll");
    s.shows("1 KiB per cell");
    s.shows("permissions (c)");
    let first = heap(pids[0]);
    s.terminal.until("the cursor in the heap", |s| s.text().contains(&format!("0x{:x} · [heap]", first + 0xc00)));
    let zoom = s.line("per cell");
    // The list of the call sites, sorted by something else than at first.
    s.press("3");
    s.shows("by live bytes (s)");
    s.press("s");
    s.shows("by live blocks (s)");
    for n in 2..=3 {
        let pid = s.restarts(n);
        pids.push(pid);
        s.shows("by live blocks (s)");
        s.press("1");
        s.shows("permissions (c)");
        assert_eq!(s.line("per cell"), zoom);
        assert_eq!(cursor(&mut s) - heap(pid), 0xc00);
        s.press("3");
        s.shows("by live blocks (s)");
    }
    let report = s.quits();
    assert!(dir.has_only(&pids), "{}", dir.said());
    let place = dir.0.canonicalize().unwrap();
    let out: String = pids.iter().map(|pid| format!("{pid} in {} with one two\n", place.display())).collect();
    assert_eq!(fs::read_to_string(dir.path("out")).unwrap(), out);
    let log = fs::read_to_string(dir.path("log")).unwrap();
    for (pid, name) in pids.iter().zip(["s.mlvr", "s-2.mlvr", "s-3.mlvr"]) {
        assert!(report.contains(&format!("to {name}")), "{name} is not in the report");
        // For root, su is a program like any other.
        assert!(is_root() || log.contains(&pid.to_string()), "run {pid} is not in the log: {log}");
        let reader = Reader::open(&dir.path(name)).unwrap_or_else(|e| panic!("{name}: {e:#}"));
        assert_eq!(reader.header().target_pid, *pid);
        let mut blocks = 0;
        Player::new(reader).for_each_event(|e| blocks += usize::from(matches!(e.body, Body::Alloc { .. }))).unwrap();
        assert!(blocks > 0, "{name} has no allocations");
    }
    assert_eq!(dir.files("run"), Vec::<String>::new(), "files are left");
}

/// The program that runs is worth more than one that could not be started. memlive says
/// what is wrong, and tries again when the user says so.
#[test]
fn a_program_that_cannot_be_started_now_leaves_the_running_one_alone() {
    let dir = Dir::new("cannot", WAITS);
    let mut s = dir.run(&[]);
    let first = s.has_run(1);
    s.shows("per cell");
    dir.remove();
    s.terminal.write(CTRL_R);
    s.shows("memlive cannot start ./prog again now, because its file is missing. Press Ctrl+R again once it is there");
    dir.write(WAITS);
    // A linker still writes it.
    let mut linker = Command::new("bash");
    linker.args(["-c", "exec 3>>prog && : >linking; read -r"]).current_dir(&dir.0).stdin(Stdio::piped());
    let mut linker = linker.spawn().unwrap();
    wait_until("the file being written", || dir.path("linking").exists());
    s.terminal.write(CTRL_R);
    s.shows("memlive cannot start ./prog again now, because its file is still being written. Press Ctrl+R again once");
    drop(linker.stdin.take());
    linker.wait().unwrap();
    Command::new("chmod").args(["-x", "prog"]).current_dir(&dir.0).status().unwrap();
    s.terminal.write(CTRL_R);
    s.shows("cannot start ./prog: Permission denied. Press Ctrl+R again once it can be started");
    // Its interpreter is not there.
    dir.write("#!/nonexistent/sh\n");
    s.terminal.write(CTRL_R);
    s.shows("Press Ctrl+R again once it can be started");
    assert_eq!(dir.said(), format!("starts {first}\n"), "it still runs, and nothing else did");
    dir.write(WAITS);
    s.terminal.write(CTRL_R);
    s.shows(QUESTION);
    s.press("n");
    s.shows("prog keeps running");
    let second = s.restarts(2);
    s.quits();
    assert!(dir.has_only(&[first, second]), "{}", dir.said());
}

/// The file can go after memlive has looked: here the program takes it along as it ends.
/// Nothing runs then, and memlive says why and waits for the user.
#[test]
fn a_start_that_fails_after_all_can_be_tried_again() {
    let dir = Dir::new("fails", &vanishes());
    let mut s = dir.run(&["--record", "s.mlvr"]);
    let first = s.has_run(1);
    s.shows("per cell");
    s.press("3");
    s.shows("by live bytes (s)");
    let why = "memlive cannot start ./prog again now, because its file is missing. Ctrl+R: try again, q: quit";
    s.terminal.write(CTRL_R);
    s.shows(QUESTION);
    s.press("y");
    s.shows(why);
    // The view of the last run is still there behind it. The signal was memlive's.
    s.shows("by live bytes (s)");
    s.shows("■ ended by memlive");
    s.terminal.write(CTRL_R);
    std::thread::sleep(Duration::from_millis(500));
    s.shows(why);
    dir.write(WAITS);
    s.terminal.write(CTRL_R);
    let second = s.has_restarted(2);
    s.shows("by live bytes (s)");
    let report = s.quits();
    assert!(dir.has_only(&[first, second]), "{}", dir.said());
    assert!(report.contains("to s.mlvr") && report.contains("to s-2.mlvr"));
}

/// Told to leave while the program is being ended, or while there is none, memlive leaves
/// no program behind, and the terminal as it was. A closed one is left alone.
#[test]
fn leaving_during_a_restart_leaves_no_program_behind() {
    for (program, shows) in [(stays(), "stopping prog to start it again"), (vanishes(), "Ctrl+R: try again")] {
        for closes in [false, true] {
            let dir = Dir::new("leaves", &program);
            let mut s = dir.run(&[]);
            let pid = s.has_run(1);
            s.shows("per cell");
            s.terminal.write(CTRL_R);
            s.shows(QUESTION);
            s.press("y");
            s.shows(shows);
            if closes {
                s.terminal.terminal = fs::File::open("/dev/null").unwrap();
                s.terminal.ends();
            } else {
                kill(s.terminal.program.id(), libc::SIGTERM);
                let report = in_one_line(&s.ends());
                assert!(report.contains("which memlive ended to start it again:"));
            }
            assert!(!runs(pid), "the program still runs");
            assert_eq!(dir.runs().len(), 1, "another run was started: {}", dir.said());
            assert_eq!(dir.files("run"), Vec::<String>::new(), "files are left");
        }
    }
}

/// A program that has ended by itself is started again without a question, however short
/// it runs, and the last line says how.
#[test]
fn a_program_that_ends_at_once_starts_again_at_once() {
    let dir = Dir::new("short", "#!/bin/bash\necho \"starts $$\" >>\"$0.said\"\n");
    let mut s = dir.run(&["-f"]);
    for n in 1..=5 {
        let pid = s.has_run(n);
        s.terminal.until("its end", |s| {
            let header = s.rows[0].iter().collect::<String>();
            header.contains(&format!("pid {pid} ")) && header.contains("exited with code 0")
        });
        if n == 5 {
            s.shows("Ctrl+R start again");
        }
        s.terminal.write(CTRL_R);
    }
    s.has_run(6);
    s.quits();
}

/// A program that takes no notice of SIGTERM is killed after a second.
#[test]
fn a_program_that_ignores_the_signal_is_killed_for_the_next_run() {
    let dir = Dir::new("stubborn", &stays());
    let mut s = dir.run(&[]);
    let first = s.has_run(1);
    s.shows("per cell");
    s.terminal.write(CTRL_R);
    s.shows(QUESTION);
    let asked = Instant::now();
    s.press("y");
    s.shows("stopping prog to start it again. If it has not exited after a second, memlive kills it");
    s.has_restarted(2);
    assert!(asked.elapsed() >= Duration::from_secs(1));
    assert!(!runs(first), "the first still runs");
    s.quits();
    assert!(!dir.said().contains("two at once"));
}

/// The children of a run that still run are named, and those of the next one are watched:
/// each has its recording beside that of its parent.
#[test]
fn children_that_outlive_their_run_are_named() {
    let start = "sleep 1000 & echo \"child $!\" >>\"$0.said\"\ntrap";
    let dir = Dir::new("children", &WAITS.replace("trap", start).replace("exec 9>>\"$0.lock\"\nflock", ": flock"));
    /// Kills the children at the end.
    struct Children<'a>(&'a Dir);
    impl Children<'_> {
        fn pids(&self) -> Vec<u32> {
            self.0.said().lines().filter_map(|line| line.strip_prefix("child ")?.parse().ok()).collect()
        }
    }
    impl Drop for Children<'_> {
        fn drop(&mut self) {
            for pid in self.pids() {
                // SAFETY: a plain system call. The children sleep for longer than any test.
                unsafe { libc::kill(pid as i32, libc::SIGKILL) };
            }
        }
    }
    let children = Children(&dir);
    let mut s = dir.run(&["-f", "--record", "s.mlvr"]);
    s.has_run(1);
    wait_until("the first child", || !children.pids().is_empty());
    let first_child = children.pids()[0];
    let beside = dir.path(&format!("s-{first_child}.mlvr"));
    s.terminal.until("the child's recording", |_| Reader::open(&beside).is_ok());
    s.terminal.write(CTRL_R);
    s.shows(QUESTION);
    s.press("y");
    s.shows("memlive ended prog, but 1 process");
    s.shows(&format!("{first_child} (sleep)"));
    s.has_restarted(2);
    wait_until("the second child", || children.pids().len() == 2);
    let second_child = children.pids()[1];
    let beside = dir.path(&format!("s-2-{second_child}.mlvr"));
    s.terminal.until("the child's recording", |_| Reader::open(&beside).is_ok());
    let report = in_one_line(&s.quits());
    assert!(report.contains(&format!("still run: {first_child} (sleep), {second_child} (sleep)")));
    for name in ["s.mlvr", "s-2.mlvr", &format!("s-{first_child}.mlvr"), &format!("s-2-{second_child}.mlvr")] {
        assert!(report.contains(name), "{name} is not in the report");
        Reader::open(&dir.path(name)).unwrap_or_else(|e| panic!("{name}: {e:#}"));
    }
}

/// The end of a run also ends what memlive downloads. The next run asks for it again.
#[test]
fn debug_files_are_asked_for_in_the_next_run_too() {
    if Command::new("curl").arg("--version").stdout(Stdio::null()).status().is_err() {
        return skip(Need::Curl, "curl is not installed");
    }
    static ASKED: AtomicUsize = AtomicUsize::new(0);
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("--debuginfod=http://{}", server.local_addr().unwrap());
    std::thread::spawn(move || {
        // It gives no answer.
        for _ in server.incoming() {
            ASKED.fetch_add(1, Ordering::Relaxed);
        }
    });
    let asked = || ASKED.load(Ordering::Relaxed);
    let dir = Dir::new("asks", WAITS);
    let mut s = dir.run(&[&url]);
    s.has_run(1);
    s.terminal.until("the server being asked", |_| asked() > 0);
    let before = asked();
    s.restarts(2);
    s.terminal.until("the server being asked again", |_| asked() > before);
    s.quits();
}

/// What memlive holds: its threads, and its open files by name.
fn holds(memlive: &Child) -> (usize, Vec<String>) {
    let proc = PathBuf::from(format!("/proc/{}", memlive.id()));
    let threads = fs::read_dir(proc.join("task")).unwrap().count();
    let files = fs::read_dir(proc.join("fd")).unwrap();
    let name = |file: &Path| match fs::read_link(file) {
        // Without the numbers of pipes, sockets and processes.
        Ok(name) => name.to_string_lossy().chars().filter(|c| !c.is_ascii_digit()).collect(),
        Err(e) => {
            assert_eq!(e.kind(), ErrorKind::NotFound);
            String::new()
        }
    };
    let mut names: Vec<String> = files.map(|f| name(&f.unwrap().path())).filter(|name| !name.is_empty()).collect();
    names.sort();
    (threads, names)
}

/// What `memlive` has allocated of the memory in RAM, in KiB.
fn allocated(memlive: &Child) -> u64 {
    let status = fs::read_to_string(format!("/proc/{}/status", memlive.id())).unwrap();
    let line = status.lines().find_map(|line| line.strip_prefix("RssAnon:")).unwrap();
    line.split_whitespace().next().unwrap().parse().unwrap()
}

/// memlive can stay open for a day of work: no run leaves threads, files or memory.
#[test]
fn many_runs_leave_nothing_behind_in_memlive() {
    const MORE: usize = 18;
    let dir = Dir::new("many", WAITS);
    let mut s = dir.run(&["-f"]);
    s.has_run(1);
    s.shows("per cell");
    s.restarts(2);
    // Threads that only start something have ended by then.
    std::thread::sleep(Duration::from_secs(1));
    let before = holds(&s.terminal.program);
    let allocated_before = allocated(&s.terminal.program);
    for n in 3..3 + MORE {
        s.restarts(n);
    }
    let memlive = &s.terminal.program;
    // A child of the last run can have a session where none had one before: that takes some,
    // but fewer than one for each run in between.
    wait_until("about as many threads and files as before", || {
        let now = holds(memlive);
        let has_grown = now.0 >= before.0 + MORE || now.1.len() >= before.1.len() + MORE;
        if has_grown {
            println!("{now:?}, before {before:?}");
        }
        !has_grown
    });
    // Those of this run: the program, and its two children if memlive has seen them.
    let buffers = dir.files("run");
    assert!(buffers.len() <= 3, "{buffers:?}");
    let now = allocated(memlive);
    assert!(now < allocated_before + 8 * 1024, "{now} KiB, and {allocated_before} KiB after two runs");
    s.quits();
}
