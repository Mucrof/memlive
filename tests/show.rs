//! `memlive show`: the map of a process, printed once.

use std::fs;
use std::os::unix::fs::symlink;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, is_root, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-show-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        Dir(dir)
    }

    /// A shell with the name `name`, which is that of the link that starts it. It waits,
    /// and `argument` is one of its arguments.
    fn run(&self, name: &str, argument: &str) -> Running {
        let file = self.0.join(name);
        if !file.exists() {
            symlink("/bin/sh", &file).unwrap();
        }
        waiting(Command::new(&file).args(["-c", "echo runs; read line", argument]))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `shell`, once it has printed "runs" and waits for a line.
fn waiting(shell: &mut Command) -> Running {
    let mut shell = shell.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("starting a shell");
    let mut line = [0; 5];
    std::io::Read::read_exact(shell.stdout.as_mut().unwrap(), &mut line).expect("the shell runs");
    Running(shell)
}

/// A process, killed when dropped.
struct Running(Child);

impl Running {
    fn pid(&self) -> String {
        self.0.id().to_string()
    }

    /// The value of `field` in the process's status.
    fn status(&self, field: &str) -> String {
        let status = fs::read_to_string(format!("/proc/{}/status", self.pid())).unwrap();
        let value = status.lines().find_map(|line| line.strip_prefix(field)?.strip_prefix(':'));
        value.unwrap_or_else(|| panic!("no {field} in {status}")).trim().to_string()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A name that no other process on this machine has.
fn unique(name: &str) -> String {
    format!("{name}{}", std::process::id())
}

/// `memlive show ARGS`, in the environment of a terminal.
fn show(args: &[&str]) -> Command {
    let mut cmd = Command::new(MEMLIVE);
    as_in_a_terminal(&mut cmd).arg("show").args(args).stdin(Stdio::null());
    cmd
}

/// `cmd` with the variables that a terminal with 24-bit color sets, whatever that of the
/// tests has set.
fn as_in_a_terminal(cmd: &mut Command) -> &mut Command {
    let of_the_user = ["COLUMNS", "LINES", "NO_COLOR", "MEMLIVE_CELL_SCALE"];
    of_the_user.iter().for_each(|variable| _ = cmd.env_remove(variable));
    cmd.env("TERM", "xterm-256color").env("COLORTERM", "truecolor")
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).expect("text")
}

/// What `cmd` prints into a pipe, once it has ended without a complaint.
fn printed(cmd: &mut Command) -> String {
    let Output { status, stdout, stderr } = cmd.output().expect("starting memlive");
    assert!(status.success() && stderr.is_empty(), "{status}: {}", text(stderr));
    text(stdout)
}

/// What `cmd` says on its way out, after which it has printed nothing.
fn refused(cmd: &mut Command) -> String {
    let Output { status, stdout, stderr } = cmd.output().expect("starting memlive");
    let said = text(stderr);
    assert_eq!((status.code(), stdout.is_empty()), (Some(1), true), "{said}");
    said
}

/// The codes in `text` that a terminal acts on, but for those that set colors and weights
/// of text.
fn acted_on(text: &str) -> Vec<&str> {
    let after = text.split('\x1b').skip(1);
    let colors = |code: &str| {
        let numbers = code.strip_prefix('[').and_then(|code| code.split_once('m')).map(|(numbers, _)| numbers);
        numbers.is_some_and(|numbers| numbers.bytes().all(|b| b.is_ascii_digit() || b == b';'))
    };
    after.filter(|code| !colors(code)).collect()
}

/// `text` without its colors.
fn plain(text: &str) -> String {
    let mut parts = text.split('\x1b');
    let first = parts.next().unwrap_or_default().to_string();
    parts.fold(first, |all, part| all + part.split_once('m').map_or(part, |(_, rest)| rest))
}

/// The columns of the longest line, and the number of lines.
fn size(text: &str) -> (usize, usize) {
    (text.lines().map(|line| line.chars().count()).max().unwrap_or(0), text.lines().count())
}

/// A pipe gets characters alone, as wide as a terminal of old, with a letter for each
/// kind of memory: the lowest mapping, which is the program's own file, and the stack
/// near the end.
#[test]
fn a_pipe_gets_plain_text() {
    let dir = Dir::new("pipe");
    let name = unique("pipe");
    let process = dir.run(&name, "x");
    let map = printed(&mut show(&[&name]));
    assert!(!map.contains('\x1b'), "{map}");
    let (columns, rows) = size(&map);
    assert!(columns <= 80 && rows <= 22, "{columns}x{rows}\n{map}");
    let first = map.lines().next().unwrap();
    let figures = format!(" · pid {} · ", process.pid());
    assert!(first.starts_with(&format!("{name} -c echo")) && first.contains(&figures), "{first}");
    assert!(first.contains(" in RAM · "), "{first}");
    let lowest = fs::read_to_string(format!("/proc/{}/maps", process.pid())).unwrap();
    let lowest = u64::from_str_radix(lowest.split('-').next().unwrap(), 16).unwrap();
    let addresses = map.lines().filter_map(|line| u64::from_str_radix(line.split_once(' ')?.0, 16).ok());
    let first_row = addresses.min().expect("rows with their addresses");
    assert!(first_row <= lowest, "{first_row:x} {lowest:x}\n{map}");
    // How many sentences there is room for depends on the addresses.
    for legend in ["In RAM, by kind of memory:", "RR read-only ", "CC code ", "SS stack ", "in RAM CC all "] {
        assert!(map.contains(legend), "{legend}\n{map}");
    }
}

/// A terminal gets colors and nothing else to act on, and all of it is on the screen at
/// once, with the command above it and the prompt under it.
#[test]
fn a_terminal_gets_color_and_shows_all_of_it() {
    let dir = Dir::new("terminal");
    let process = dir.run(&unique("terminal"), "x");
    for (columns, rows) in [(80, 24), (120, 40), (200, 50)] {
        let mut memlive = Terminal::start(&mut show(&[&process.pid()]), (columns, rows), Duration::from_secs(60));
        assert!(memlive.status().success());
        memlive.read();
        let written = text(std::mem::take(&mut memlive.written));
        assert!(written.contains("\x1b[38;2;"), "{written:?}");
        assert_eq!(acted_on(&written), [""; 0], "{written:?}");
        let (wide, high) = size(&plain(&written));
        assert!(wide <= columns.into() && high <= usize::from(rows) - 2, "{wide}x{high} on {columns}x{rows}");
        assert!(wide > usize::from(columns) * 3 / 4, "{wide} of {columns} columns are used");
    }
}

/// Color where it is asked for, and none where it is not wanted.
#[test]
fn color_is_a_matter_of_choice() {
    let process = waiting(Command::new("sh").args(["-c", "echo runs; read line"]));
    let pid = process.pid();
    let in_terminal = |cmd: &mut Command| {
        let mut memlive = Terminal::start(cmd, (80, 24), Duration::from_secs(60));
        assert!(memlive.status().success());
        memlive.read();
        text(std::mem::take(&mut memlive.written)).contains('\x1b')
    };
    // The interface's colors, each after one that `watch` knows too.
    assert!(printed(&mut show(&["--color", "always", &pid])).contains("\x1b[94;38;2;86;156;214m"));
    // Empty, and not removed: under sudo, memlive looks for a variable that it lacks in the
    // processes above it, and this one can have it.
    assert!(printed(show(&["--color", "always", &pid]).env("COLORTERM", "")).contains("\x1b[94;38;5;"));
    assert!(!in_terminal(&mut show(&["--color", "never", &pid])));
    assert!(!in_terminal(show(&[&pid]).env("NO_COLOR", "1")));
    assert!(!in_terminal(show(&[&pid]).env("TERM", "dumb")));
    assert!(in_terminal(show(&[&pid]).env("NO_COLOR", "")), "an empty variable says nothing");
    assert!(in_terminal(show(&["--color", "always", &pid]).env("NO_COLOR", "1")), "the option comes first");
}

/// `watch -c` shows the map in color, whatever colors it knows, and all of it. The name is
/// in its own command line too, which does not make it one of those meant.
#[test]
fn watch_shows_the_map_in_color() {
    if Command::new("watch").arg("--version").output().is_err() {
        return skip(Need::System, "there is no `watch` here");
    }
    let dir = Dir::new("watch");
    let argument = unique("watched");
    let process = dir.run(&unique("program"), &argument);
    let mut watch = Command::new("watch");
    watch.args(["--color", "--interval", "600", MEMLIVE, "show", "--color", "always", &argument]);
    // In a language without a character set, it leaves out all that is not ASCII.
    watch.env("LC_ALL", "C.UTF-8");
    let mut screen = Terminal::start(as_in_a_terminal(&mut watch), (100, 30), Duration::from_secs(60));
    screen.until_text(&format!(" · pid {} · ", process.pid()));
    // Each kind of memory has two of the twelve in the legend. `watch` moves to most rows
    // with a code that the test's screen does not know, so what it has written counts.
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        screen.read();
        let written = String::from_utf8_lossy(&screen.written);
        let colors = (31..=36).chain(91..=96).filter(|color| written.contains(&format!("\x1b[{color}m")));
        if colors.count() >= 6 {
            break;
        }
        assert!(Instant::now() < until, "{written:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `watch` says in variables how large its screen is, and the option says it anywhere.
#[test]
fn the_size_is_that_of_the_screen_it_is_for() {
    let process = waiting(Command::new("sh").args(["-c", "echo runs; read line"]));
    let pid = process.pid();
    let wide = printed(show(&[&pid]).env("COLUMNS", "150").env("LINES", "50"));
    let (columns, rows) = size(&wide);
    assert!((120..=150).contains(&columns) && (23..=48).contains(&rows), "{columns}x{rows}\n{wide}");
    let small = printed(show(&["--size", "60x20", &pid]).env("COLUMNS", "150").env("LINES", "50"));
    let (columns, rows) = size(&small);
    // The prompt has a row under it. Whether the command has one above it depends on the
    // addresses, on a terminal as low as this.
    assert!(columns <= 60 && rows <= 19, "{columns}x{rows}\n{small}");
}

/// Who has larger cells in the interface gets them here as well. A row of them takes two
/// rows of the terminal, with the address beside the second. A value that names no size
/// is told, and the cells have their normal one.
#[test]
fn the_cells_are_as_large_as_in_the_interface() {
    let process = waiting(Command::new("sh").args(["-c", "echo runs; read line"]));
    let scaled = |scale: &str| {
        let mut cmd = show(&[&process.pid()]);
        cmd.env("MEMLIVE_CELL_SCALE", scale);
        cmd
    };
    // The map begins under the ruler. Its addresses stand in the second row of a larger
    // square.
    let begins_with_address = |map: &str| {
        let mut below = map.lines().skip_while(|line| !line.contains(" +0 ")).skip(1);
        below.next().is_some_and(|line| !line.starts_with(' '))
    };
    let map = printed(&mut scaled("2"));
    assert!(map.contains(" +0 ") && !begins_with_address(&map), "{map}");
    let Output { status, stdout, stderr } = scaled("3").output().expect("starting memlive");
    let (map, said) = (text(stdout), text(stderr));
    assert!(status.success() && begins_with_address(&map), "{status}\n{map}");
    assert!(said.starts_with("MEMLIVE_CELL_SCALE must be 1, 2, 4 or 8, not \"3\""), "{said}");
}

/// Of several processes with a name, none is shown, and all are listed. One that only
/// has the word somewhere in its command line is not shown at once either.
#[test]
fn a_name_that_means_no_single_process_is_no_answer() {
    let dir = Dir::new("names");
    let name = unique("several");
    let processes = [dir.run(&name, "first"), dir.run(&name, "second")];
    let said = refused(&mut show(&[&name]));
    assert!(
        said.contains(&format!("2 processes have the name {name}. Choose one of them by its process ID")),
        "{said}"
    );
    for (process, argument) in processes.iter().zip(["first", "second"]) {
        let is_it = |line: &str| line.trim_start().starts_with(&process.pid()) && line.ends_with(argument);
        assert!(said.lines().any(is_it), "{said}");
    }
    assert!(processes.iter().any(|process| said.contains(&format!("memlive show {}\n", process.pid()))), "{said}");

    let word = unique("word");
    let other = dir.run(&unique("other"), &format!("sleep 1; ./{word} 5"));
    let said = refused(&mut show(&[&word]));
    assert!(said.contains(&format!("run: memlive show {}\n", other.pid())), "{said}");

    let nobody = unique("nobody");
    let said = refused(&mut show(&[&nobody]));
    assert!(said.contains(&format!("has the name {nobody}, and no")), "{said}");
    assert!(is_root() || said.ends_with(&format!("run: sudo {MEMLIVE} show {nobody}\n")), "{said}");
}

/// What has no memory to show is told in a sentence each, and not taken for something else.
#[test]
fn a_process_without_memory_to_show_is_told() {
    let said = refused(&mut show(&["4194305"]));
    assert_eq!(said, "Error: there is no process with ID 4194305\n");

    // Not waited for, it stays as a zombie.
    let ended = Running(Command::new("true").spawn().unwrap());
    let until = Instant::now() + Duration::from_secs(10);
    while !ended.status("State").starts_with('Z') {
        assert!(Instant::now() < until, "true has not ended");
        std::thread::sleep(Duration::from_millis(5));
    }
    let said = refused(&mut show(&[&ended.pid()]));
    assert_eq!(said, format!("Error: process {} (true) has ended, so it has no memory to show\n", ended.pid()));

    // This test runs on a thread of its own.
    // SAFETY: a plain system call.
    let thread = unsafe { libc::gettid() };
    let own = std::process::id();
    let said = refused(&mut show(&[&thread.to_string()]));
    assert!(said.contains(&format!("{thread} is a thread of process {own}. ")), "{said}");
    assert!(said.ends_with(&format!("run: memlive show {own}\n")), "{said}");
}

/// The process of another user: the full command that shows it.
#[test]
fn a_process_of_another_user_needs_sudo() {
    if is_root() {
        return skip(Need::User, "root may look at every process");
    }
    let said = refused(&mut show(&["1"]));
    let command = format!("run: sudo {MEMLIVE} show 1\n");
    assert!(said.starts_with("Error: process 1 (") && said.ends_with(&command), "{said}");
}

/// The process does not notice: nothing wakes it or holds it, and its memory stays as it
/// was.
#[test]
fn the_process_does_not_notice() {
    let process = waiting(Command::new("sh").args(["-c", "echo runs; read line"]));
    let until = Instant::now() + Duration::from_secs(10);
    while !process.status("State").starts_with('S') {
        assert!(Instant::now() < until, "the shell does not wait");
        std::thread::sleep(Duration::from_millis(5));
    }
    let is = || {
        let switches = ["voluntary_ctxt_switches", "nonvoluntary_ctxt_switches", "VmRSS"];
        let maps = fs::read_to_string(format!("/proc/{}/maps", process.pid())).unwrap();
        (switches.map(|field| process.status(field)), maps)
    };
    let before = is();
    printed(&mut show(&[&process.pid()]));
    assert_eq!(is(), before);
}

/// A program can call itself anything. The terminal acts on none of it.
#[test]
fn a_hostile_name_is_only_text() {
    let mut shell = Command::new("sh");
    let hostile = "\x1b]0;owned\x07\x1b[2J\u{202e}\nname";
    let process = waiting(shell.arg0(hostile).args(["-c", "echo runs; read line"]));
    let first = "\\u{1b}]0;owned\\u{7}\\u{1b}[2J\\u{202e}\\u{a}name";
    let map = printed(&mut show(&[&process.pid()]));
    assert!(map.starts_with(&first[..25]) && !map.contains(['\x1b', '\x07', '\u{202e}']), "{map:?}");
    let colored = printed(&mut show(&["--color", "always", "--size", "200x50", &process.pid()]));
    assert_eq!(acted_on(&colored), [""; 0], "{colored:?}");
    assert!(plain(&colored).starts_with(first), "{colored:?}");
}

/// Whoever reads may stop reading, as `head` does.
#[test]
fn a_closed_pipe_is_no_error() {
    let process = waiting(Command::new("sh").args(["-c", "echo runs; read line"]));
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = show(&[&process.pid()]).stdout(writer).output().unwrap();
    assert!(out.status.success() && out.stderr.is_empty(), "{:?}", out);
}

/// `cmd` as on a kernel older than 6.7: it does not know the calls that newer ones have
/// for the pages in RAM and for the mappings (`PAGEMAP_SCAN`, `PROCMAP_QUERY`).
fn on_an_old_kernel(cmd: &mut Command) -> &mut Command {
    let step = |code: u32, k: u32, jt, jf| libc::sock_filter { code: code as u16, jt, jf, k };
    let load = |at| step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, at, 0, 0);
    let is = |k, jt, jf| step(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, k, jt, jf);
    let answer = |k| step(libc::BPF_RET | libc::BPF_K, k, 0, 0);
    let filter = [
        // The number of the system call, then the second argument.
        load(0),
        is(libc::SYS_ioctl as u32, 0, 4),
        load(24),
        is(0xc060_6610, 1, 0),
        is(0xc068_6611, 0, 1),
        answer(libc::SECCOMP_RET_ERRNO | libc::ENOTTY as u32),
        answer(libc::SECCOMP_RET_ALLOW),
    ];
    let install = move || {
        let program = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr().cast_mut() };
        // SAFETY: two system calls, of which the second reads the filter.
        let failed = unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) != 0
        };
        if failed { Err(std::io::Error::last_os_error()) } else { Ok(()) }
    };
    // SAFETY: it only makes system calls.
    unsafe { cmd.pre_exec(install) }
}

/// Memory that a program has only read takes no RAM: the kernel shows its page of zeros
/// there. An old kernel does not say so when it lists the pages, and memlive asks again.
/// All of the process's own pages are shared with this test, whose copy it is, which the
/// list does not tell from the page of zeros either.
#[test]
fn memory_only_read_takes_no_ram_on_an_old_kernel_either() {
    const SIZE: usize = 48 << 20;
    // SAFETY: the child makes system calls and reads a mapping of its own, until it is
    // killed.
    let child = unsafe {
        let child = libc::fork();
        if child == 0 {
            let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
            let memory = libc::mmap(std::ptr::null_mut(), SIZE, libc::PROT_READ, flags, -1, 0).cast::<u8>();
            (0..SIZE).step_by(4096).for_each(|at| _ = memory.add(at).read_volatile());
            loop {
                libc::raise(libc::SIGSTOP);
            }
        }
        // Until it has stopped itself.
        assert_eq!(libc::waitpid(child, &mut 0, libc::WUNTRACED), child);
        child
    };
    // The sum of the anonymous memory, in the legend: a size and its unit.
    let in_ram = |cmd: &mut Command| {
        let map = printed(cmd);
        let mut words = map.split_whitespace().skip_while(|&word| word != "anonymous").skip(1);
        let (size, unit) = words.next().zip(words.next()).unwrap_or_else(|| panic!("{map}"));
        (size.parse::<f64>().unwrap_or_else(|_| panic!("{map}")), unit.to_string())
    };
    let pid = child.to_string();
    let (now, before) = (in_ram(&mut show(&[&pid])), in_ram(on_an_old_kernel(&mut show(&[&pid]))));
    // SAFETY: ends the child made above.
    unsafe {
        libc::kill(child, libc::SIGKILL);
        libc::waitpid(child, &mut 0, 0);
    }
    assert_eq!(now, before);
    assert!(now.1 != "MiB" || now.0 < 48.0, "{now:?}: the memory that was only read counts");
}
