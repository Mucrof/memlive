//! Programs do the same under memlive as without it. Each test runs a program
//! alone and then recorded, and compares what it wrote to its output and to its
//! error output, and how it ended.
#![cfg(feature = "collect")]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use mlv_testkit::person::Person;
use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, is_root, skip, skip_part};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// The longest that a run may take, memlive's start and end included. A program
/// that waits for ever under memlive fails its test instead of holding it up.
const LIMIT: Duration = Duration::from_secs(60);

/// Makes the directory `path`, in which anyone may write.
fn for_everyone(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o1777)).unwrap();
}

/// A directory of the test's own, removed when dropped. Anyone may write in it:
/// as root, memlive writes its files as the user who ran sudo.
struct Dir {
    path: PathBuf,
    /// The test's programs are root if the test is. Others run as the user who ran
    /// sudo, under memlive as well as alone.
    root: bool,
}

impl Dir {
    fn new(what: &str) -> Dir {
        let path = std::env::temp_dir().join(format!("memlive-ordinary-{what}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        for_everyone(&path);
        Dir { path, root: false }
    }

    /// For programs that need root, or the same user as memlive.
    fn for_root(what: &str) -> Dir {
        let mut dir = Dir::new(what);
        dir.root = true;
        dir
    }

    /// The path of the file `name` in it.
    fn path(&self, name: &str) -> String {
        self.path.join(name).to_str().expect("a temporary path in UTF-8").to_string()
    }

    /// Writes the file `name`; its path.
    fn file(&self, name: &str, text: &str) -> String {
        let path = self.path(name);
        fs::write(&path, text).unwrap();
        path
    }

    /// Runs a compiler with `args`; whether it built what it was to build.
    fn build(&self, compiler: &str, args: &[&str]) -> bool {
        Command::new(compiler).args(args).current_dir(&self.path).status().is_ok_and(|s| s.success())
    }

    /// `env`, which stands where memlive does: it starts a program for a test without it.
    fn env(&self) -> Command {
        let mut cmd = Command::new("/usr/bin/env");
        if let Some(person) = Person::who_ran_sudo().filter(|_| !self.root) {
            person.runs(&mut cmd);
        }
        cmd
    }

    /// `memlive COMMAND`, which starts a program.
    fn memlive(&self, command: &[&str]) -> Command {
        let mut cmd = Command::new(MEMLIVE);
        cmd.args(command);
        if self.root && is_root() {
            cmd.arg("--as-root");
        }
        cmd
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// A process killed and reaped when dropped.
struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Reap {
    /// Waits for the process to end, for at most [`LIMIT`].
    fn wait(&mut self, what: &str) -> ExitStatus {
        let deadline = Instant::now() + LIMIT;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "{what} still runs after {LIMIT:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// What a program did.
#[derive(Debug, PartialEq, Eq)]
struct Did {
    output: String,
    errors: String,
    /// Its exit code, or 128 and the number of the signal that ended it, as a
    /// shell gives it.
    status: i32,
}

/// How memlive has the program.
#[derive(Clone, Copy, Debug)]
enum How {
    /// `memlive record` starts it.
    Recorded,
    /// A shell that `memlive record` starts, and that alone is recorded, starts
    /// it: the program is not to notice memlive then.
    Child,
    /// A shell that `memlive run -f` starts, in a terminal, starts it, and
    /// memlive follows it.
    Followed,
    /// `memlive record -p` attaches to it while it runs (see [`same_attached`]).
    Attached,
    /// The same, for a program that memlive keeps its agent out of.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    Probed,
}

const EVERY_WAY: [How; 3] = [How::Recorded, How::Child, How::Followed];

/// Runs `program` with its arguments, alone and in each of the ways `how`, and
/// checks that it does the same each time. What it does alone is returned.
#[track_caller]
fn same(dir: &Dir, how: &[How], program: &[&str]) -> Did {
    let alone = alone(dir, program);
    for &how in how {
        let (did, said) = recorded(dir, how, program);
        assert_eq!(did, alone, "{how:?}, {program:?} (left) does not do what it does alone (right); memlive:\n{said}");
    }
    alone
}

/// The same with memlive attached to `program` while it runs, which takes root.
/// The program says that it is "ready", and then reads a line from its input:
/// memlive attaches in between.
#[track_caller]
fn same_attached(dir: &Dir, program: &[&str]) {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return skip_part(Need::Root, "memlive attaches to a running program as root (run the test binary with sudo)");
    }
    same(dir, &[How::Attached], program);
}

/// Waits until `ready` holds, for at most [`LIMIT`].
fn until(what: &str, ready: impl Fn() -> bool) {
    let deadline = Instant::now() + LIMIT;
    while !ready() {
        assert!(Instant::now() < deadline, "waited {LIMIT:?} until {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The files that a run leaves in its directory.
struct Files {
    output: PathBuf,
    errors: PathBuf,
    status: PathBuf,
    recording: PathBuf,
}

impl Files {
    fn new(dir: &Dir) -> Files {
        static RUNS: AtomicU32 = AtomicU32::new(0);
        let n = RUNS.fetch_add(1, Ordering::Relaxed);
        let path = |what: &str| dir.path.join(format!("{n}.{what}"));
        Files { output: path("output"), errors: path("errors"), status: path("status"), recording: path("mlvr") }
    }

    /// Sets `cmd` to run `script` in a shell, which finds the files by name and
    /// `program` as its arguments.
    fn shell(&self, cmd: &mut Command, script: &str, program: &[&str]) {
        cmd.args(["/bin/sh", "-c", script, "sh"])
            .args(program)
            // build.rs has this one, and cargo sets it for the tests that it runs.
            .env_remove("MEMLIVE_COMMIT")
            .env("OUTPUT", &self.output)
            .env("ERRORS", &self.errors)
            .env("STATUS", &self.status);
    }

    /// How the program ended, once the shell that started it has written it.
    fn status(&self) -> Option<i32> {
        fs::read_to_string(&self.status).ok()?.strip_suffix('\n')?.parse().ok()
    }

    fn did(&self, status: i32) -> Did {
        let read = |path: &Path| String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).into_owned();
        Did { output: read(&self.output), errors: read(&self.errors), status }
    }
}

/// The program takes the shell's place, so that memlive's own program is the
/// one tested.
const EXEC: &str = r#"exec "$@" >"$OUTPUT" 2>"$ERRORS" </dev/null"#;
/// The same for a program that gets a line of input once memlive is attached.
const WITH_INPUT: &str = r#"exec "$@" >"$OUTPUT" 2>"$ERRORS""#;
/// The shell starts the program, and writes how it ended.
const CHILD: &str = r#""$@" >"$OUTPUT" 2>"$ERRORS" </dev/null; echo $? >"$STATUS""#;

fn alone(dir: &Dir, program: &[&str]) -> Did {
    let files = Files::new(dir);
    let mut cmd = dir.env();
    files.shell(&mut cmd, EXEC, program);
    files.did(as_shell(Reap(cmd.spawn().unwrap()).wait("the program alone")))
}

/// How a program ended, as a [`Did::status`].
fn as_shell(status: ExitStatus) -> i32 {
    status.code().unwrap_or_else(|| 128 + status.signal().unwrap())
}

/// What `program` did under memlive, and what memlive said.
fn recorded(dir: &Dir, how: How, program: &[&str]) -> (Did, String) {
    let files = Files::new(dir);
    let mut status = None;
    let said = match how {
        How::Recorded | How::Child => {
            let script = if let How::Recorded = how { EXEC } else { CHILD };
            let mut cmd = dir.memlive(&["record"]);
            files.shell(cmd.arg("-o").arg(&files.recording).arg("--"), script, program);
            let said = files.recording.with_extension("said");
            cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(fs::File::create(&said).unwrap());
            let ended = Reap(cmd.spawn().expect("starting memlive")).wait("memlive");
            let said = fs::read_to_string(&said).unwrap();
            // The program's own end: the shell's, for one that it started.
            let expected = if let How::Recorded = how { ended_with(&said) } else { 0 };
            assert_eq!(as_shell(ended), expected, "memlive: {ended}\n{said}");
            said
        }
        How::Followed => {
            let mut cmd = dir.memlive(&["run", "-f"]);
            files.shell(cmd.arg("--"), CHILD, program);
            in_terminal(&mut cmd, || files.status().is_some())
        }
        How::Attached | How::Probed => {
            let mut alone = dir.env();
            files.shell(&mut alone, WITH_INPUT, program);
            let mut running = Reap(alone.stdin(Stdio::piped()).spawn().unwrap());
            until("the program is ready", || files.did(0).output.starts_with("ready\n"));
            let said = files.recording.with_extension("said");
            let mut cmd = Command::new(MEMLIVE);
            cmd.args(["record", "-p", &running.0.id().to_string(), "-o"]).arg(&files.recording);
            cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(fs::File::create(&said).unwrap());
            let mut memlive = Reap(cmd.spawn().expect("starting memlive"));
            until("memlive records", || fs::read_to_string(&said).unwrap().contains("Press Ctrl-C"));
            running.0.stdin.take().unwrap().write_all(b"\n").unwrap();
            status = Some(as_shell(running.wait("the program")));
            let ended = memlive.wait("memlive");
            let said = fs::read_to_string(&said).unwrap();
            assert!(ended.success(), "memlive: {ended}\n{said}");
            let agent = said.contains("agent (malloc");
            assert_eq!(agent, matches!(how, How::Attached), "whether the agent is in the program:\n{said}");
            said
        }
    };
    let status = match how {
        How::Recorded => Some(ended_with(&said)),
        How::Child | How::Followed => files.status(),
        How::Attached | How::Probed => status,
    };
    (files.did(status.unwrap_or(-1)), said)
}

/// Runs memlive in a terminal until `ended` says that the program has ended.
/// Returns what the terminal shows then.
fn in_terminal(cmd: &mut Command, ended: impl Fn() -> bool) -> String {
    cmd.env("TERM", "xterm-256color").env("MEMLIVE_GRAPHICS", "off");
    let mut memlive = Terminal::start(cmd, (120, 40), LIMIT);
    memlive.until("the program's end", |_| ended());
    memlive.write(b"q");
    memlive.ends();
    memlive.screen.text()
}

/// Follows a shell, the `program` that it starts and all of their children, so many
/// `processes`. Returns the events that memlive recorded of each, first those of the
/// one with the most allocations.
fn events_of_each(dir: &Dir, program: &[&str], processes: usize) -> Vec<String> {
    let files = Files::new(dir);
    // memlive puts the recordings of the children beside the first one.
    let recordings = files.recording.with_extension("recordings");
    for_everyone(&recordings);
    let mut cmd = dir.memlive(&["run", "-f"]);
    cmd.arg("--record").arg(recordings.join("shell.mlvr"));
    files.shell(cmd.arg("--"), CHILD, program);
    // The recording of a child begins some time after the child has started.
    let recorded = || fs::read_dir(&recordings).unwrap().count() == processes;
    in_terminal(&mut cmd, || files.status().is_some() && recorded());
    let events = |recording: PathBuf| {
        let mut export = Command::new(MEMLIVE);
        let done = export.args(["export", "--format", "jsonl", "-o", "-"]).arg(recording).output().unwrap();
        assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
        String::from_utf8(done.stdout).unwrap()
    };
    let mut each: Vec<_> = fs::read_dir(recordings).unwrap().map(|file| events(file.unwrap().path())).collect();
    each.sort_by_cached_key(|events| std::cmp::Reverse(allocated(events)));
    each
}

/// How many allocations there are among `events`.
fn allocated(events: &str) -> usize {
    events.matches(r#""kind":"Alloc""#).count()
}

/// How memlive says that its program ended, as a [`Did::status`].
fn ended_with(said: &str) -> i32 {
    let number = |after: &str, to: &str| {
        let (_, rest) = said.split_once(after)?;
        rest.split(to).next()?.trim().parse::<i32>().ok()
    };
    number("the program exited with code ", "\n")
        .or_else(|| {
            let (_, rest) = said.split_once("the program was killed by ")?;
            Some(128 + rest.split_once('(')?.1.split(')').next()?.parse::<i32>().ok()?)
        })
        .unwrap_or_else(|| panic!("memlive does not say how the program ended:\n{said}"))
}

// ----- C++ libraries -------------------------------------------------------------

/// A C++ library: it allocates while it is loaded and as it works, with the
/// forms of new that throw, that return null and that align, throws an
/// exception of its own, and asks for more memory than there is.
const LIBRARY: &str = r#"
#include <new>
#include <stdexcept>
#include <string>
#include <vector>
struct alignas(64) Wide { char c[64]; };
static std::string made_at_load(100, 'x');
extern "C" int work(int n) {
    size_t total = made_at_load.size();
    std::vector<std::string> v;
    for (int i = 0; i < n; i++) v.push_back(std::string(50 + i, 'a'));
    for (auto &s : v) total += s.size();
    delete new Wide;
    delete[] new (std::nothrow) int[10];
    try { throw std::runtime_error("ours"); } catch (const std::exception &e) { total += std::string(e.what()).size(); }
    volatile size_t huge = (size_t)1 << 62;
    try { ::operator delete(::operator new(huge)); } catch (const std::bad_alloc &) { total += 1000; }
    if (!::operator new(huge, std::nothrow)) total += 2000;
    return (int)total;
}
"#;

/// A C program that opens each of the libraries it is given, twice over, and
/// closes it again.
const HOST: &str = r#"
#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    for (int i = 0; i < 2 * (argc - 1); i++) {
        void *h = dlopen(argv[1 + i % (argc - 1)], RTLD_NOW | RTLD_LOCAL);
        if (!h) { fprintf(stderr, "%s\n", dlerror()); return 2; }
        printf("%d\n", ((int (*)(int))dlsym(h, "work"))(10));
        fflush(stdout);
        dlclose(h);
    }
    return 7;
}
"#;

/// A C program has no C++ runtime until it opens a library that brings one,
/// and only that library sees it: the shared runtime, or one of its own. The
/// agent's own operators new and delete, found first, would have nothing to
/// call. So it is with python3 and its C++ modules.
#[test]
fn a_c_program_opens_cxx_libraries() {
    let dir = Dir::new("cxx");
    let (host, library) = (dir.file("host.c", HOST), dir.file("library.cc", LIBRARY));
    if !dir.build("gcc", &["-O1", "-o", "host", &host]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let shared = ["-O1", "-shared", "-fPIC", &library, "-o"];
    if !dir.build("g++", &[&shared[..], &["shared.so"]].concat()) {
        return skip(Need::Gxx, "g++ could not build the library");
    }
    let (host, shared_runtime) = (dir.path("host"), dir.path("shared.so"));
    let did = same(&dir, &EVERY_WAY, &[&host, &shared_runtime]);
    assert_eq!((did.output.as_str(), did.status), ("3649\n3649\n", 7));
    // Its own copy of the runtime needs the archive of it, which a
    // distribution may leave out.
    let own = ["own.so", "-static-libstdc++", "-static-libgcc"];
    if !dir.build("g++", &[&shared[..], &own].concat()) {
        return skip_part(Need::Gxx, "g++ could not build the library with the runtime in it");
    }
    let own_runtime = dir.path("own.so");
    same(&dir, &EVERY_WAY, &[&host, &own_runtime]);
    same(&dir, &[How::Recorded], &[&host, &own_runtime, &shared_runtime]);
}

/// An exception that a Python program does not catch ends it with a traceback
/// and exit code 1. A distribution may have Python load modules of its own at
/// that moment, C++ ones among them (Ubuntu's crash reporter loads apt_pkg).
#[test]
fn a_python_program_ends_in_an_exception() {
    let dir = Dir::new("python");
    let program = "import json\nd = json.loads('{\"a\": [1, 2]}')\nprint(d)\nd['b']\n";
    let script = dir.file("script.py", program);
    if !Command::new("python3").arg("--version").output().is_ok_and(|o| o.status.success()) {
        return skip(Need::Python3, "there is no python3");
    }
    let did = same(&dir, &EVERY_WAY, &["python3", &script]);
    assert_eq!((did.output.as_str(), did.status), ("{'a': [1, 2]}\n", 1));
    assert!(did.errors.ends_with("KeyError: 'b'\n"), "{}", did.errors);
}

// ----- plug-ins ------------------------------------------------------------------

/// A program that opens a plug-in by its name alone, from its own code and from a
/// library that has a plug-in of its own. Each says in its RUNPATH where its
/// plug-ins are.
const PLUGGED: &str = r#"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
int open_plugin(void);
static int own_plugin(void) {
    void *h = dlopen("libplugin.so", RTLD_NOW);
    if (!h) { puts(dlerror()); return -1; }
    int (*says)(void) = (int (*)(void))dlsym(h, "says");
    int said = says();
    dlclose(h);
    return said;
}
#ifdef LIBRARY
int open_plugin(void) { return own_plugin(); }
#else
int main(void) {
    puts("ready");
    fflush(stdout);
    getchar();
    for (int i = 0; i < 3; i++) printf("%d %d\n", own_plugin(), open_plugin());
    return 0;
}
#endif
"#;

/// The dynamic loader searches for a plug-in on behalf of the library that opens
/// it. The agent, which passes the call on, is not that library.
#[test]
fn programs_and_libraries_find_their_plugins() {
    let dir = Dir::new("plugins");
    let source = dir.file("plugged.c", PLUGGED);
    let says = |n: u32| format!("#include <stdlib.h>\nint says(void) {{ free(malloc(100)); return {n}; }}\n");
    let (first, second) = (dir.file("first.c", &says(1)), dir.file("second.c", &says(2)));
    for name in ["one", "two"] {
        fs::create_dir(dir.path.join(name)).unwrap();
    }
    let built = dir.build("gcc", &["-shared", "-fPIC", "-o", "one/libplugin.so", &first])
        && dir.build("gcc", &["-shared", "-fPIC", "-o", "two/libplugin.so", &second])
        && dir.build(
            "gcc",
            &[
                "-shared",
                "-fPIC",
                "-DLIBRARY",
                "-o",
                "libplugged.so",
                &source,
                "-Wl,--enable-new-dtags,-rpath,$ORIGIN/two",
            ],
        )
        && dir.build(
            "gcc",
            &["-o", "plugged", &source, "-L.", "-lplugged", "-Wl,--enable-new-dtags,-rpath,$ORIGIN:$ORIGIN/one"],
        );
    if !built {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let did = same(&dir, &EVERY_WAY, &[&dir.path("plugged")]);
    assert_eq!(did.output, "ready\n1 2\n1 2\n1 2\n");
    same_attached(&dir, &[&dir.path("plugged")]);
}

/// A program that opens a library in a scope of its own, as PHP opens its
/// extensions: the library finds the functions of the C library before those of
/// anything that was preloaded. The program frees what the library makes, and the
/// library what the program makes.
const SCOPES: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef LIBRARY
void *made(void) { return realloc(malloc(100), 5000); }
void gone(void *block) { free(block); }
#else
int main(int argc, char **argv) {
    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL | RTLD_DEEPBIND);
    if (!library) { puts(dlerror()); return 1; }
    void *(*made)(void) = (void *(*)(void))dlsym(library, "made");
    void (*gone)(void *) = (void (*)(void *))dlsym(library, "gone");
    puts("ready");
    fflush(stdout);
    getchar();
    for (int i = 0; i < 500; i++) {
        free(made());
        gone(malloc(400));
    }
    puts("done");
    return 0;
}
#endif
"#;

/// The calls of such a library must not pass the agent by: memlive would take
/// the program's frees for errors, and its blocks for leaks.
#[test]
fn a_library_in_a_scope_of_its_own() {
    let dir = Dir::new("scopes");
    let source = dir.file("scopes.c", SCOPES);
    let built = dir.build("gcc", &["-shared", "-fPIC", "-DLIBRARY", "-o", "extension.so", &source])
        && dir.build("gcc", &["-o", "scopes", &source]);
    if !built {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let program = [&*dir.path("scopes"), &*dir.path("extension.so")];
    let did = same(&dir, &EVERY_WAY, &program);
    assert_eq!(did.output, "ready\ndone\n");
    same_attached(&dir, &program);
    let (_, said) = recorded(&dir, How::Recorded, &program);
    assert!(allocations(&said) >= 1500 && !said.contains("bad frees: "), "{said}");
}

// ----- what a program inherits ---------------------------------------------------

/// Says which descriptors a program inherits. One that is recorded has one of
/// memlive's as well, under a high number: the programs that it executes may find
/// memlive in no other way.
const LISTS: &str = r#"
ls -l /proc/self/fd | grep -v memlive-agent-rings | sed -n 's/.* \([0-9]*\) -> .*/\1/p' | tr '\n' ' '
echo
"#;

/// A shell script that says what else a process has from the one that started it:
/// its environment, its limits, how it handles signals. The three variables with
/// which memlive speaks to its agent are left out.
const INHERITS: &str = r#"
grep -E '^(Umask|Seccomp|NoNewPrivs|Sig(Blk|Ign|Cgt)|Cpus_allowed|Groups|Uid|Gid|Cap)' /proc/self/status
cat /proc/self/limits /proc/self/oom_score_adj
echo "nice $(nice)"
env | grep -vE '^(OUTPUT|ERRORS|STATUS|LD_PRELOAD|MEMLIVE_AGENT|ASAN_OPTIONS|TERM|MEMLIVE_GRAPHICS|_)=' | sort
"#;

/// Starts itself again, in a way that the agent does not see. The second one reads
/// its environment, and what else the kernel tells a program, as Go's runtime does:
/// from the end of its arguments on. It names the variables with which memlive
/// speaks to its agent, and the descriptors that it inherited.
const LIKE_GO: &str = r#"
#include <fcntl.h>
#include <link.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
    static const char *const memlives[] = {"LD_PRELOAD=", "MEMLIVE_AGENT=", "ASAN_OPTIONS="};
    if (argc == 1) {
        int status;
        if (!vfork()) {
            execl(argv[0], argv[0], "again", (char *)0);
            _exit(1);
        }
        return wait(&status) < 0 || status;
    }
    char **e = argv + argc + 1;
    for (; *e; e++)
        for (int i = 0; i < 3; i++)
            if (!strncmp(*e, memlives[i], strlen(memlives[i]))) puts(*e);
    ElfW(auxv_t) *a = (ElfW(auxv_t) *)(e + 1);
    while (a->a_type != AT_NULL && a->a_type != AT_PAGESZ) a++;
    printf("a page has %lu bytes\n", a->a_type == AT_PAGESZ ? (unsigned long)a->a_un.a_val : 0);
    for (int fd = 3; fd < 1024; fd++)
        if (fcntl(fd, F_GETFD) != -1) printf("descriptor %d\n", fd);
}
"#;

/// A program starts with what it starts with alone. And a program that the
/// recorded one starts, and that memlive does not follow, gets nothing of
/// memlive's, neither a variable nor a descriptor.
#[test]
fn a_program_inherits_what_it_does_alone() {
    let dir = Dir::new("inherits");
    let script = dir.file("inherits.sh", &[LISTS, INHERITS].concat());
    let did = same(&dir, &EVERY_WAY, &["/bin/sh", &script]);
    assert!(did.output.contains("Max open files") && did.output.contains("PATH="), "{did:?}");
    let script = r#"ls -l /proc/self/fd | sed -n 's/.* \([0-9]*\) -> .*/\1/p' | tr '\n' ' '
        env | grep -E 'LD_PRELOAD|MEMLIVE|ASAN'; echo "$?""#;
    let not_followed = [How::Recorded, How::Child];
    let did = same(&dir, &not_followed, &["/bin/sh", "-c", script]);
    assert!(did.output.ends_with(" 1\n"), "{did:?}");
    let program = dir.file("like_go.c", LIKE_GO);
    if !dir.build("gcc", &["-O2", "-o", "like_go", &program]) {
        return skip_part(Need::Gcc, "gcc could not build the test program");
    }
    let did = same(&dir, &not_followed, &[&dir.path("like_go")]);
    assert!(did.output.starts_with("a page has "), "{did:?}");
}

/// A program with a child that becomes the program again, with the environment that
/// `main` got as its third argument. That one says what is in it.
const THIRD_ARGUMENT: &str = r#"
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv, char **envp) {
    if (argc > 1) {
        int all = 0, empty = 0;
        for (char **e = envp; *e; e++) all++, empty += !**e;
        return printf("%d variables, %d of them empty\n", all, empty) < 0;
    }
    char *again[] = {argv[0], "again", 0};
    if (!fork()) execve(argv[0], again, envp);
    return wait(NULL) < 0;
}
"#;

/// The agent takes memlive's variables out of the environment of a child. They leave
/// no trace, whichever way the child finds its environment.
#[test]
fn a_child_passes_on_the_environment_that_main_got() {
    let dir = Dir::new("third");
    let source = dir.file("third.c", THIRD_ARGUMENT);
    if !dir.build("gcc", &["-O1", "-o", "third", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let did = same(&dir, &[How::Recorded, How::Child], &[&dir.path("third")]);
    assert!(did.output.ends_with(" variables, 0 of them empty\n"), "{did:?}");
}

/// A program that hands bad addresses to the functions that start others, and says
/// what came of it.
const BAD_ADDRESSES: &str = r#"
#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#define TRIES(call) (errno = 0, r = (call), printf("%s: %d, %s\n", #call, r, strerror(errno)))
int main(void) {
    char *bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *program = "/bin/true", *argv[] = {"true", 0}, *env[] = {"A=1", 0}, *bad_env[] = {"A=1", bad, 0};
    pid_t child;
    int r;
    TRIES(execv(NULL, argv));
    TRIES(execve(bad, argv, env));
    TRIES(execve(program, argv, bad_env));
    TRIES(execve(program, argv, (char **)bad));
    TRIES(posix_spawn(&child, bad, NULL, NULL, argv, env));
    TRIES(posix_spawn(&child, program, NULL, NULL, argv, bad_env));
    if (!(child = vfork())) _exit(execve(program, argv, bad_env) == -1 && errno == EFAULT ? 5 : 6);
    TRIES(waitpid(child, &r, 0) == child ? WEXITSTATUS(r) : -1);
    fflush(stdout);
    TRIES(execve(program, argv, NULL));
}
"#;

/// The kernel answers a bad address with an error. A program can ask for a shell that
/// `SHELL` does not name, say, and go on with another.
#[test]
fn a_program_hands_bad_addresses_to_exec() {
    let dir = Dir::new("bad");
    let source = dir.file("bad.c", BAD_ADDRESSES);
    if !dir.build("gcc", &["-O1", "-w", "-o", "bad", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let did = same(&dir, &EVERY_WAY, &[&dir.path("bad")]);
    assert_eq!((did.output.matches("Bad address").count(), did.status), (6, 0), "{did:?}");
}

/// A thread with the smallest stack that there is starts a program, with each of two
/// functions.
const STARTS_ON_A_SMALL_STACK: &str = r#"
#include <limits.h>
#include <pthread.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
static void *starts(void *none) {
    char *argv[] = {"true", 0};
    pid_t child;
    int status = posix_spawn(&child, "/bin/true", NULL, NULL, argv, environ);
    printf("posix_spawn: %d\n", status);
    waitpid(child, &status, 0);
    printf("ended with %d\n", status);
    if (!(child = vfork())) execve("/bin/true", argv, environ), _exit(1);
    waitpid(child, &status, 0);
    printf("ended with %d\n", status);
    return none;
}
int main(void) {
    pthread_attr_t a;
    pthread_t t;
    pthread_attr_init(&a);
    pthread_attr_setstacksize(&a, PTHREAD_STACK_MIN);
    if (pthread_create(&t, &a, starts, NULL) != 0) return 1;
    return pthread_join(t, NULL);
}
"#;

/// The agent makes the environment of the program on the stack of the thread that
/// starts it. There may be little of it, and many variables.
#[test]
fn a_program_starts_others_on_a_small_stack() {
    let dir = Dir::new("starts");
    let source = dir.file("starts.c", STARTS_ON_A_SMALL_STACK);
    if !dir.build("gcc", &["-O1", "-pthread", "-o", "starts", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let variables: Vec<String> = (0..150).map(|i| format!("VARIABLE_{i}=1")).collect();
    let mut program = vec!["/usr/bin/env"];
    program.extend(variables.iter().map(String::as_str));
    let starts = dir.path("starts");
    program.push(&starts);
    let did = same(&dir, &EVERY_WAY, &program);
    assert_eq!(did.output, "posix_spawn: 0\nended with 0\nended with 0\n", "{did:?}");
}

/// A user can have an LD_PRELOAD and options for AddressSanitizer of their own.
/// memlive adds to both, and takes only that out again.
#[test]
fn a_program_keeps_the_users_own_preloaded_libraries() {
    let dir = Dir::new("preloaded");
    let files = Files::new(&dir);
    let mut cmd = Command::new(MEMLIVE);
    cmd.env("LD_PRELOAD", "libm.so.6:libdl.so.2").env("ASAN_OPTIONS", "detect_leaks=0");
    let script = "env | grep -E 'LD_PRELOAD|MEMLIVE|ASAN' | sort";
    files.shell(cmd.arg("record").arg("-o").arg(&files.recording).arg("--"), CHILD, &["/bin/sh", "-c", script]);
    let memlive = cmd.stdin(Stdio::null()).output().expect("starting memlive");
    let said = String::from_utf8_lossy(&memlive.stderr);
    assert!(said.contains("agent (malloc"), "the agent is not in the program:\n{said}");
    let did = files.did(files.status().unwrap());
    assert_eq!(did.output, "ASAN_OPTIONS=detect_leaks=0\nLD_PRELOAD=libm.so.6:libdl.so.2\n", "{did:?}");
}

/// A script with a file and a pipe of its own under the numbers 3 and 4, as
/// scripts have them for a lock or a log. The programs that it starts inherit
/// them.
const DESCRIPTORS: &str = r#"
exec 3<>"$0.lock"
mkfifo "$0.pipe"
exec 4<>"$0.pipe"
echo locked >&3
cat "$0.lock"
rm "$0.pipe"
"#;

/// The numbers of a script's descriptors are its own. A program that took one of
/// them for memlive's file would read the wrong file, or wait for the pipe.
#[test]
fn a_script_names_its_descriptors() {
    let dir = Dir::new("descriptors");
    let script = dir.file("descriptors.sh", &[DESCRIPTORS, LISTS].concat());
    let did = same(&dir, &EVERY_WAY, &["/bin/sh", &script]);
    assert!(did.output.starts_with("locked\n0 1 2 3 4 "), "{did:?}");
}

/// Python closes every descriptor in the programs that it starts. They find the
/// agent all the same, and nothing complains on their error output, which Python
/// reads. AppArmor confines the last of them.
const SUBPROCESS: &str = r#"
import shutil, subprocess, sys
print("ready", flush=True)
sys.stdin.readline()
print(subprocess.run(["sh", "-c", "ls /; echo problem >&2; exit 3"], capture_output=True))
print(subprocess.run(["true"], close_fds=False, capture_output=True))
if shutil.which("tcpdump"):
    print(subprocess.run(["tcpdump", "--version"], capture_output=True))
"#;

#[test]
fn python_starts_programs() {
    let dir = Dir::new("subprocess");
    if !dir.build("python3", &["-c", ""]) {
        return skip(Need::Python3, "there is no python3 here");
    }
    let script = dir.file("starts.py", SUBPROCESS);
    let did = same(&dir, &EVERY_WAY, &["python3", &script]);
    assert!(did.output.contains(r"stderr=b'problem\n'") && did.errors.is_empty(), "{did:?}");
    same_attached(&dir, &["python3", &script]);
    // Executed by an attached program, it gets the agent from there.
    same_attached(&dir, &["/bin/sh", "-c", r#"exec python3 "$0""#, &script]);
}

/// A shell runs on after memlive was killed, and names the agent to every program
/// that it starts. They run as if memlive had never been there.
#[test]
fn a_shell_outlives_memlive() {
    // The shell can only end memlive if both have the same user.
    let dir = Dir::for_root("outlives");
    let files = Files::new(&dir);
    let script = r#"
        exec >"$OUTPUT" 2>"$ERRORS"
        kill -KILL $PPID
        while [ -d "/proc/$PPID" ]; do sleep 0.01; done
        /bin/echo one
        sh -c 'env | grep -E "LD_PRELOAD|MEMLIVE|ASAN"; echo "$?"'
        echo done >"$STATUS"
    "#;
    let mut cmd = dir.memlive(&["record"]);
    files.shell(cmd.arg("-o").arg(&files.recording).arg("--"), script, &[]);
    let ended = Reap(cmd.stdin(Stdio::null()).stderr(Stdio::null()).spawn().expect("starting memlive")).wait("memlive");
    assert_eq!(ended.signal(), Some(libc::SIGKILL));
    until("the shell is done", || fs::read_to_string(&files.status).is_ok_and(|s| s == "done\n"));
    let did = files.did(0);
    assert_eq!((did.output.as_str(), did.errors.as_str()), ("one\n1\n", ""));
}

/// Two programs, one started by the other, and what each writes.
const STARTS: &str = r#"echo one; sh -c 'echo two; exit 3'"#;

/// Without a place for the agent's file, as for a user without a home directory,
/// programs load it through a descriptor that they inherit. Nothing else changes
/// for them.
#[test]
fn a_user_without_a_home_directory() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return skip(Need::User, "for root the file is in /run (run the test binary without sudo)");
    }
    let dir = Dir::new("homeless");
    let program = ["/bin/sh", "-c", STARTS];
    let alone = alone(&dir, &program);
    let files = Files::new(&dir);
    let mut cmd = Command::new(MEMLIVE);
    for name in ["HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"] {
        cmd.env_remove(name);
    }
    files.shell(cmd.arg("record").arg("-o").arg(&files.recording).arg("--"), EXEC, &program);
    let memlive = cmd.stdin(Stdio::null()).output().expect("starting memlive");
    let said = String::from_utf8_lossy(&memlive.stderr);
    assert!(said.contains("agent (malloc"), "the agent is not in the program:\n{said}");
    assert_eq!(files.did(as_shell(memlive.status)), alone, "{said}");
}

/// A program in a container has files of its own, and does not find memlive's.
/// memlive attaches to it all the same, and to the programs that it executes. It
/// opens nothing that the container has in place of its file: with a pipe there,
/// memlive would wait for ever, and hold the program up.
#[test]
fn a_program_that_does_not_see_the_agents_file() {
    let dir = Dir::for_root("container");
    let pipes = r#"mkdir /run/memlive; for n in $names; do mkfifo "/run/memlive/$n"; done"#;
    for theirs in ["", pipes] {
        let script = format!(
            r#"names=$(ls /run/memlive 2> /dev/null); mount -t tmpfs none /run; {theirs}
            echo ready; read -r _; exec /bin/sh -c "$0""#
        );
        same_attached(&dir, &["unshare", "--mount", "/bin/sh", "-c", &script, STARTS]);
    }
}

/// A program that goes into a sandbox, and then becomes another program, as `bwrap`
/// does. That one may not look at memlive any more, or does not find the agent's
/// library. memlive records it all the same: it would show the figures of the
/// first program otherwise.
#[test]
fn a_program_that_becomes_another_in_a_sandbox() {
    let dir = Dir::new("sandbox");
    let source = dir.file("allocates.c", ALLOCATES);
    if !dir.build("gcc", &["-O1", "-o", "allocates", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let program = dir.path("allocates");
    let records = |dir: &Dir, sandbox: &[&str]| {
        let alone = alone(dir, sandbox);
        let (did, said) = recorded(dir, How::Recorded, sandbox);
        assert_eq!(did, alone, "{sandbox:?} (left) does not do what it does alone (right); memlive:\n{said}");
        assert!(allocations(&said) >= 1000, "{sandbox:?}: these are not the program's allocations:\n{said}");
    };
    let works = |sandbox: &[&str]| {
        let works = Command::new(sandbox[0]).args(&sandbox[1..]).arg("true").status().is_ok_and(|s| s.success());
        if !works {
            skip_part(Need::System, format!("{} does not work here", sandbox[0]));
        }
        works
    };
    let sandbox = ["unshare", "--user"];
    if works(&sandbox) {
        records(&dir, &[&sandbox[..], &[&program]].concat());
    }
    // bwrap starts the program in a child of its own. AppArmor has a profile for
    // bwrap on some systems, and none for the program.
    let sandbox = ["bwrap", "--dev-bind", "/", "/"];
    if works(&sandbox) {
        let inside = [&sandbox[..], &[&program]].concat();
        same(&dir, &EVERY_WAY, &inside);
        // The shell, bwrap and the program.
        let most = allocated(&events_of_each(&dir, &inside, 3)[0]);
        assert!(most >= 1000, "{inside:?}: the program's allocations are missing: {most}");
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return skip_part(Need::Root, "only root can mount something (run the test binary with sudo)");
    }
    // The library is in /run for root.
    let root = Dir::for_root("mounts");
    let hidden = "mount -t tmpfs none /run";
    records(&root, &["unshare", "--mount", "/bin/sh", "-c", &format!(r#"{hidden}; exec "$0""#), &program]);
    // Without /proc, no library can be named to the program. It runs, untraced.
    let script = format!(r#"{hidden}; mount -t tmpfs none /proc; exec "$0""#);
    same(&root, &[How::Recorded], &["unshare", "--mount", "/bin/sh", "-c", &script, &program]);
}

/// A program that makes a child with a system call, as sandboxes do, so that the C
/// library runs no fork handlers in it. The parent allocates before the child does,
/// and waits for it then. With an argument, a child that it forks does all of that.
const MAKES_A_CHILD: &str = r#"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static void *volatile kept[500];
int main(int argc, char **argv) {
    int go[2];
    if (argc > 1 && fork() != 0) return wait(NULL) < 0;
    kept[0] = malloc(100);
    if (pipe(go) != 0) return 1;
    long child = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
    if (child == 0) {
        char c;
        if (read(go[0], &c, 1) != 1) return 1;
        for (int i = 0; i < 500; i++) kept[i] = malloc(300);
        usleep(500000);
        return 3;
    }
    usleep(50000);
    void *volatile of_the_parent[90];
    for (int i = 0; i < 90; i++) of_the_parent[i] = malloc(7000);
    if (write(go[1], "x", 1) != 1) return 1;
    int status = 0;
    waitpid(child, &status, 0);
    for (int i = 0; i < 100; i++) {
        void *volatile p = malloc(50);
        free(p);
    }
    free(kept[0]);
    printf("%d\n", WEXITSTATUS(status));
    return 0;
}
"#;

/// Such a child has a copy of what the agent knows of its parent. Its allocations
/// are not its parent's all the same, and its parent's are not lost. With `-f`,
/// memlive follows the child.
#[test]
fn a_child_that_the_c_library_does_not_know_of() {
    let dir = Dir::new("child");
    let source = dir.file("child.c", MAKES_A_CHILD);
    if !dir.build("gcc", &["-O1", "-o", "child", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let program = dir.path("child");
    assert_eq!(same(&dir, &EVERY_WAY, &[&program]).output, "3\n");
    let (_, said) = recorded(&dir, How::Recorded, &[&program]);
    assert!((101..500).contains(&allocations(&said)), "these are not the parent's allocations:\n{said}");
    assert!(!said.contains("lost"), "{said}");
    // With the shell, and in the second case with the one that forks the parent.
    for (program, processes) in [(&[&*program][..], 3), (&[&program, "forked"], 4)] {
        let each = events_of_each(&dir, program, processes);
        let [child, parent, ..] = &each[..] else { panic!("{} processes", each.len()) };
        let made = (allocated(child), allocated(parent));
        let right = (500..600).contains(&made.0) && (101..500).contains(&made.1);
        assert!(right, "{program:?}: allocations of child and parent: {made:?}");
        // The parent has allocated some blocks since it made the child, whose first
        // call comes later. The child does not have them.
        let times = |of: &str| {
            let time = |l: &str| l.split_once(r#""ts_ns":"#)?.1.split(',').next()?.parse::<u64>().ok();
            parent.lines().filter(|l| l.contains(of)).map(|l| time(l).unwrap()).collect::<Vec<_>>()
        };
        let (made, since) = (times(r#""src":"Agent","kind":"Fork""#), times(r#""size":7000,"#));
        let first = since.iter().min().expect("the parent's blocks");
        assert!(
            since.len() == 90 && made.iter().max().is_some_and(|fork| fork < first),
            "{program:?}: {made:?}, {first}"
        );
        // The child may have blocks that the parent has freed since, so no free in the
        // child can be told to be a wrong one.
        assert!(child.contains(r#""kind":"HeapTraced","from_start":false"#), "{program:?}: {child}");
    }
}

/// AppArmor confines some programs that every system has. The profile of tcpdump
/// keeps it from the files of its user, and so from the agent's library. It gets a
/// descriptor of a copy, from memlive and from a program that becomes tcpdump: a
/// shell, or one in a namespace, where nobody may read the kernel's list of profiles.
#[test]
fn a_program_that_may_not_open_the_agents_file() {
    let program = ["tcpdump", "--version"];
    let Ok(alone) = Command::new(program[0]).args(&program[1..]).output() else {
        return skip(Need::System, "there is no tcpdump here");
    };
    let dir = Dir::new("confined");
    let recording = dir.path("tcpdump.mlvr");
    let shell = ["/bin/sh", "-c", r#"exec "$@""#, "sh"];
    let namespace = ["unshare", "--user"];
    let mut befores = vec![&[][..], &shell];
    if Command::new("unshare").args(["--user", "true"]).status().is_ok_and(|s| s.success()) {
        befores.push(&namespace);
    }
    let mut all = Vec::new();
    for before in befores {
        let output = dir.path(&format!("output.{}", all.len()));
        let mut cmd = Command::new(MEMLIVE);
        cmd.args(["record", "-o", &recording, "--program-output", &output, "--"]).args(before).args(program);
        let memlive = cmd.stdin(Stdio::null()).output().expect("starting memlive");
        let said = String::from_utf8_lossy(&memlive.stderr);
        assert!(memlive.status.success(), "{said}");
        let wrote = fs::read(&output).unwrap();
        assert_eq!(wrote, [&alone.stdout[..], &alone.stderr].concat(), "what tcpdump wrote; memlive:\n{said}");
        all.push(allocations(&said));
    }
    // That program made some as well.
    assert!(all[0] > 0 && all.iter().all(|n| *n >= all[0]), "the allocations of tcpdump each time: {all:?}");
    // One that a shell starts is recorded with -f, and else it gets nothing.
    same(&dir, &[How::Child, How::Followed], &program);
}

/// The dynamic loader of a program that does not use glibc. It says whether it is
/// told to load a library. musl's would do so, and fail, as the agent needs glibc.
const OTHER_LOADER: &str = r#"
#include <sys/syscall.h>
static long call(long number, long a, long b, long c) {
#ifdef __x86_64__
    long result;
    __asm__ volatile("syscall" : "=a"(result) : "a"(number), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return result;
#else
    register long x8 __asm__("x8") = number, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
#endif
}
__attribute__((visibility("hidden"))) void look(char **stack) {
    static const char told[] = "a library is to be loaded\n", not_told[] = "nothing is to be loaded\n";
    char **e = stack + *(long *)stack + 2;
    int found = 0;
    for (; *e; e++) {
        const char *name = "LD_PRELOAD=", *p = *e;
        while (*name && *name == *p) name++, p++;
        found |= !*name;
    }
    call(SYS_write, 1, (long)(found ? told : not_told), found ? sizeof told - 1 : sizeof not_told - 1);
    call(SYS_exit_group, found, 0, 0);
}
#ifdef __x86_64__
__asm__(".globl _start\n_start: mov %rsp, %rdi\n and $-16, %rsp\n call look\n");
#else
__asm__(".globl _start\n_start: mov x0, sp\n bl look\n");
#endif
"#;

/// A program with another loader than glibc's gets nothing of memlive's, also from
/// a recorded program that becomes it: it would not start.
#[test]
fn a_program_with_another_loader() {
    let dir = Dir::new("loader");
    let loader = dir.path("ld-other.so.1");
    let sources = [dir.file("loader.c", OTHER_LOADER), dir.file("program.c", "int main(void) { return 0; }")];
    let freestanding = ["-O1", "-shared", "-fPIC", "-nostdlib", "-fno-stack-protector", "-Wl,-e,_start"];
    if !dir.build("gcc", &[&freestanding[..], &["-o", &loader, &sources[0]]].concat())
        || !dir.build("gcc", &[&format!("-Wl,--dynamic-linker={loader}"), "-o", "program", &sources[1]])
    {
        return skip(Need::Gcc, "gcc could not build the program and its loader");
    }
    let did = same(&dir, &EVERY_WAY, &[&dir.path("program")]);
    assert_eq!((did.output.as_str(), did.status), ("nothing is to be loaded\n", 0));

    // One that could be glibc's by its name, but in another root, where no library
    // is that the agent needs. A container with an older system is like that.
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return skip_part(Need::Root, "only root can give a program another root (run the test binary with sudo)");
    }
    let root = Dir::for_root("root");
    fs::copy(&loader, root.path("ld-linux.so.2")).unwrap();
    assert!(root.build("gcc", &["-Wl,--dynamic-linker=/ld-linux.so.2", "-o", "in_root", &sources[1]]));
    let did = same(&root, &EVERY_WAY, &["chroot", &root.path.display().to_string(), "/in_root"]);
    assert_eq!((did.output.as_str(), did.status), ("nothing is to be loaded\n", 0));
}

/// A program without the startup code of glibc, which needs the C library that it was
/// built with, or a newer one.
const WITHOUT_STARTUP_CODE: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#ifdef __x86_64__
__attribute__((force_align_arg_pointer))
#endif
void _start(void) {
    free(malloc(100));
    puts("it runs");
    exit(0);
}
"#;

const EXECUTES_ANOTHER: &str = r#"
#include <unistd.h>
int main(int argc, char **argv) {
    execv(argv[1], argv + 1);
    return 1;
}
"#;

/// A program can bring glibc's loader and a C library, as those of Nix do, and
/// programs that are to run on every distribution. If that library is too old for the
/// agent, the loader would not start the program with it.
#[test]
fn a_program_with_an_older_c_library_of_its_own() {
    let dir = Dir::new("own");
    let source = dir.file("own.c", WITHOUT_STARTUP_CODE);
    let loader = if cfg!(target_arch = "aarch64") { "ld-linux-aarch64.so.1" } else { "ld-linux-x86-64.so.2" };
    let named = |what: &str| format!("-Wl,{what}{}", dir.path.display());
    let linked = [&named("-rpath,"), &format!("{}/{loader}", named("--dynamic-linker="))];
    if !dir.build("gcc", &["-O1", "-nostartfiles", linked[0], linked[1], "-o", "own", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let of_the_system = |name: &str| {
        let path = Command::new("gcc").arg(format!("-print-file-name={name}")).output().unwrap().stdout;
        String::from_utf8(path).unwrap().trim_end().to_string()
    };
    for file in [loader, "libgcc_s.so.1"] {
        fs::copy(of_the_system(file), dir.path(file)).unwrap();
    }
    // The system's, without the version that the agent needs of it.
    let mut library = fs::read(of_the_system("libc.so.6")).unwrap();
    let needed = b"GLIBC_2.34\0";
    let Some(at) = library.windows(needed.len()).position(|w| w == needed) else {
        return skip(Need::System, "the agent needs nothing here that an older C library does not have");
    };
    library[at + needed.len() - 2] = b'x';
    fs::write(dir.path("libc.so.6"), library).unwrap();
    for file in [loader, "libc.so.6"] {
        fs::set_permissions(dir.path(file), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let program = dir.path("own");
    let did = same(&dir, &EVERY_WAY, &[&program]);
    assert_eq!((did.output.as_str(), did.status), ("it runs\n", 0), "{did:?}");
    // One that names the same loader, but was started through that of the system.
    let source = dir.file("another.c", EXECUTES_ANOTHER);
    assert!(dir.build("gcc", &["-O1", linked[1], "-o", "another", &source]));
    let through = format!("exec {} {} {program}", of_the_system(loader), dir.path("another"));
    let did = same(&dir, &EVERY_WAY, &["sh", "-c", &through]);
    assert_eq!((did.output.as_str(), did.status), ("it runs\n", 0), "{did:?}");
    // memlive starts it itself.
    let said = dir.path("said");
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(["record", "-o", &dir.path("own.mlvr"), "--program-output", &dir.path("output"), "--", &program]);
    let ended = cmd.stdin(Stdio::null()).stderr(fs::File::create(&said).unwrap()).status().unwrap();
    let said = fs::read_to_string(&said).unwrap();
    assert!(ended.success() && fs::read_to_string(dir.path("output")).unwrap() == "it runs\n", "{said}");
    let why = format!("the agent needs a newer C library than the program's, {}", dir.path("libc.so.6"));
    assert!(said.contains(&why), "{said}");
}

/// A program that lets any process trace it, says its number, and ends once the
/// file that its argument names is there.
const TRACEABLE: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <unistd.h>
int main(int argc, char **argv) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    free(malloc(100));
    printf("%d\n", getpid());
    fflush(stdout);
    while (access(argv[1], F_OK) != 0) usleep(10000);
    return 0;
}
"#;

/// gdb looks at a program that memlive records, and at a core file of it. It opens
/// each library by the path that the program loaded it from. If that were the path
/// of a descriptor, gdb would open one of its own, wait there for ever, and keep
/// the program stopped.
#[test]
fn gdb_looks_at_a_recorded_program() {
    let dir = Dir::new("gdb");
    let source = dir.file("traceable.c", TRACEABLE);
    if !dir.build("gcc", &["-O1", "-g", "-o", "traceable", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let gdb = |args: &[&str]| {
        let path = dir.path("gdb.said");
        let said = fs::File::create(&path).unwrap();
        // No configuration of the user's, and no server asked for debug files.
        let mut cmd = Command::new("gdb");
        cmd.args(["-batch", "-nx", "-iex", "set debuginfod enabled off"]).args(args);
        cmd.stdin(Stdio::null()).stdout(said.try_clone().unwrap()).stderr(said);
        Reap(cmd.spawn().ok()?).wait("gdb");
        Some(fs::read_to_string(path).unwrap())
    };
    if gdb(&["--version"]).is_none() {
        return skip(Need::Gdb, "there is no gdb here");
    }
    let (program, end, core) = (dir.path("traceable"), dir.path("end"), dir.path("core"));
    let files = Files::new(&dir);
    let mut cmd = Command::new(MEMLIVE);
    files.shell(cmd.arg("record").arg("-o").arg(&files.recording).arg("--"), EXEC, &[&program, &end]);
    let mut memlive = Reap(cmd.stdin(Stdio::null()).stderr(Stdio::null()).spawn().expect("starting memlive"));
    until("the program runs", || files.did(0).output.ends_with('\n'));
    let pid = files.did(0).output.trim().to_string();
    let save = format!("generate-core-file {core}");
    let running = gdb(&["-p", &pid, "-ex", "bt", "-ex", &save]).unwrap();
    fs::write(&end, "").unwrap();
    assert!(memlive.wait("memlive").success());
    let saved = gdb(&[&program, &core, "-ex", "bt"]).unwrap();
    for said in [running, saved] {
        assert!(said.contains(" main (argc="), "gdb does not show where the program is:\n{said}");
    }
}

/// A program that takes every descriptor number up to its limit for a file of its
/// own, and later counts those that no longer lead to it.
const TAKES_NUMBERS: &str = r#"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int most = sysconf(_SC_OPEN_MAX), lost = 0;
    if (most > 4096) most = 4096;
    puts("ready");
    fflush(stdout);
    getchar();
    int file = open(argv[0], O_RDONLY);
    struct stat own, st;
    fstat(file, &own);
    for (int fd = 3; fd < most; fd++) dup2(file, fd);
    free(malloc(100));
    puts("taken");
    fflush(stdout);
    getchar();
    free(malloc(100));
    for (int fd = 3; fd < most; fd++) lost += fstat(fd, &st) != 0 || st.st_ino != own.st_ino;
    printf("%d\n", lost);
    return argc == 1 ? 0 : 1;
}
"#;

/// memlive closes only what it opened in a program. A number that the program has
/// taken for a file of its own since stays open when memlive leaves.
#[test]
fn memlive_leaves_the_descriptors_of_a_program_alone() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return skip(Need::Root, "memlive attaches to a running program as root (run the test binary with sudo)");
    }
    let dir = Dir::new("numbers");
    let source = dir.file("numbers.c", TAKES_NUMBERS);
    if !dir.build("gcc", &["-O1", "-o", "numbers", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let files = Files::new(&dir);
    let mut cmd = Command::new("/usr/bin/env");
    files.shell(&mut cmd, WITH_INPUT, &[&dir.path("numbers")]);
    let mut running = Reap(cmd.stdin(Stdio::piped()).spawn().unwrap());
    let mut input = running.0.stdin.take().unwrap();
    let says = |what: &str| files.did(0).output.ends_with(what);
    until("the program is ready", || says("ready\n"));
    let said = files.recording.with_extension("said");
    let mut cmd = Command::new(MEMLIVE);
    cmd.args(["record", "-p", &running.0.id().to_string(), "-o"]).arg(&files.recording);
    let mut memlive = Reap(cmd.stdin(Stdio::null()).stderr(fs::File::create(&said).unwrap()).spawn().unwrap());
    until("memlive records", || fs::read_to_string(&said).unwrap().contains("Press Ctrl-C"));
    input.write_all(b"\n").unwrap();
    until("the program has taken every number", || says("taken\n"));
    // SAFETY: a signal to the test's own child, which it has not reaped.
    unsafe { libc::kill(memlive.0.id() as i32, libc::SIGINT) };
    memlive.wait("memlive");
    input.write_all(b"\n").unwrap();
    assert!(running.wait("the program").success());
    assert!(says("taken\n0\n"), "descriptors lost: {}", files.did(0).output);
}

// ----- sanitizers ----------------------------------------------------------------

/// The checks that gcc builds into a program with `-fsanitize=` come with a
/// malloc of their own, and AddressSanitizer ends a program that loads another
/// library first, as a preloaded agent is. memlive starts such a program without
/// its agent, and says why. As root it traces the allocations all the same. A
/// program that a shell starts finds the agent in its environment, and runs too.
#[test]
fn programs_built_with_a_sanitizer() {
    let dir = Dir::new("sanitizer");
    let source = dir.file("allocates.c", ALLOCATES);
    if !dir.build("gcc", &["-O1", "-o", "allocates", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    for sanitizer in ["address", "leak", "thread"] {
        let (option, name) = (format!("-fsanitize={sanitizer}"), format!("with-{sanitizer}"));
        if !dir.build("gcc", &["-O1", &option, "-o", &name, &source]) {
            skip_part(Need::Gcc, format!("gcc could not build the program with {option}"));
            continue;
        }
        let did = same(&dir, &EVERY_WAY, &[&dir.path(&name)]);
        assert_eq!((did.output.as_str(), did.errors.as_str(), did.status), ("ready\ndone\n", "", 5));
        // Without a shell in between, whose libraries memlive would look at.
        let mut cmd = Command::new(MEMLIVE);
        cmd.args(["record", "-o", &dir.path(&format!("{name}.mlvr")), "--", &dir.path(&name)]);
        let memlive = cmd.stdin(Stdio::null()).output().unwrap();
        let said = String::from_utf8_lossy(&memlive.stderr);
        assert_eq!(ended_with(&said), 5, "{sanitizer}: {said}");
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            // Those of the program's loop, and some that its start and its end make.
            assert!((1000..1500).contains(&allocations(&said)), "{sanitizer}: {said}");
        } else {
            assert!(said.contains("allocations are not traced: the program was built with"), "{sanitizer}: {said}");
        }
    }
}

// ----- stacks and limits of the program's own ------------------------------------

/// A program that calls a function on a stack that it made, with a guard page on
/// each side, on its main thread and on another. A few lines of assembly switch
/// to it, as in small coroutine libraries: nothing on that stack says where it
/// ends.
const STACKS: &str = r#"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#define SIZE (256 << 10)
static volatile long total;
__attribute__((noinline)) static void work(void) {
    void *volatile p = malloc(100);
    total += p != NULL;
    free(p);
}
__attribute__((noinline)) static void run_on(char *top, void (*f)(void)) {
#if defined(__x86_64__)
    register void *saved __asm__("rbx");
    __asm__ volatile("mov %%rsp, %0\n\tmov %1, %%rsp\n\tcall *%2\n\tmov %0, %%rsp" : "=&r"(saved) : "r"(top), "r"(f)
                     : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "memory", "cc");
#elif defined(__aarch64__)
    register void *saved __asm__("x19");
    __asm__ volatile("mov %0, sp\n\tmov sp, %1\n\tblr %2\n\tmov sp, %0" : "=&r"(saved) : "r"(top), "r"(f)
                     : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
                       "x15", "x16", "x17", "x18", "x30", "memory", "cc");
#endif
}
static void *rounds(void *arg) {
    char *m = mmap(0, SIZE + 2 * 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect(m + 4096, SIZE, PROT_READ | PROT_WRITE);
    for (int i = 0; i < 100; i++) run_on(m + 4096 + SIZE, work);
    return arg;
}
int main(void) {
    puts("ready");
    fflush(stdout);
    getchar();
    pthread_t t;
    rounds(0);
    pthread_create(&t, 0, rounds, 0);
    pthread_join(t, 0);
    printf("%ld\n", total);
    return 0;
}
"#;

/// The agent walks the stack of each allocation. On a stack that the program
/// made, it must stop at the end: what lies above cannot be read.
#[test]
fn a_program_allocates_on_stacks_that_it_made() {
    let dir = Dir::new("stacks");
    let source = dir.file("stacks.c", STACKS);
    if !dir.build("gcc", &["-O2", "-o", "stacks", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let did = same(&dir, &EVERY_WAY, &[&dir.path("stacks")]);
    assert_eq!((did.output.as_str(), did.status), ("ready\n200\n", 0));
    same_attached(&dir, &[&dir.path("stacks")]);
}

/// A thread with the smallest stack that there is. It goes down until about 4 KiB
/// of it are left, and allocates there, in functions that have not done so before.
const SMALL_STACK: &str = r#"
#define _GNU_SOURCE
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
static char *lowest;
#define ALLOCATES(n)                                                   \
    __attribute__((noinline)) static void *allocates##n(size_t size) { \
        void *volatile p = realloc(malloc(size), 2 * size);            \
        free(calloc(n + 1, size));                                     \
        return p;                                                      \
    }
ALLOCATES(0) ALLOCATES(1) ALLOCATES(2) ALLOCATES(3)
__attribute__((noinline)) static void down(void) {
    volatile char here[64];
    here[0] = 0;
    if (&here[0] - lowest > 4096 + 128) down();
    else {
        void *(*all[])(size_t) = {allocates0, allocates1, allocates2, allocates3};
        for (int i = 0; i < 4; i++) free(all[i](100));
    }
    here[1] = here[0];
}
static void *run(void *arg) {
    pthread_attr_t a;
    size_t size;
    pthread_getattr_np(pthread_self(), &a);
    pthread_attr_getstack(&a, (void **)&lowest, &size);
    pthread_attr_destroy(&a);
    down();
    return arg;
}
int main(void) {
    puts("ready");
    fflush(stdout);
    getchar();
    pthread_attr_t a;
    pthread_t t;
    pthread_attr_init(&a);
    pthread_attr_setstacksize(&a, PTHREAD_STACK_MIN);
    if (pthread_create(&t, &a, run, NULL) != 0) return 1;
    pthread_join(t, NULL);
    puts("done");
    return 0;
}
"#;

/// The agent works on the stack of the program's thread. There may be little of it.
#[test]
fn a_program_allocates_on_a_small_stack() {
    let dir = Dir::new("small");
    let source = dir.file("small.c", SMALL_STACK);
    if !dir.build("gcc", &["-O1", "-pthread", "-o", "small", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let did = same(&dir, &EVERY_WAY, &[&dir.path("small")]);
    assert_eq!((did.output.as_str(), did.status), ("ready\ndone\n", 0));
    same_attached(&dir, &[&dir.path("small")]);
}

/// A program that allocates, and has nothing special about it.
const ALLOCATES: &str = r#"
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    puts("ready");
    fflush(stdout);
    getchar();
    for (int i = 0; i < 1000; i++) {
        void *volatile p = malloc(100);
        free(p);
    }
    puts("done");
    return 5;
}
"#;

/// The kernel ends a program that makes a file larger than its limit
/// (`ulimit -f`, or `LimitFSIZE=` of a service), a file in memory too. The agent
/// must not make one for it.
#[test]
fn a_program_with_a_limit_of_the_size_of_files() {
    let dir = Dir::new("fsize");
    let source = dir.file("allocates.c", ALLOCATES);
    if !dir.build("gcc", &["-O1", "-o", "allocates", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let program = ["/bin/sh", "-c", r#"ulimit -f 100; exec "$0""#, &dir.path("allocates")];
    let did = same(&dir, &EVERY_WAY, &program);
    assert_eq!((did.output.as_str(), did.status), ("ready\ndone\n", 5));
    same_attached(&dir, &program);
    // The limit holds for memlive's own files as well. It says which limit.
    let script = r#"ulimit -f 100; exec "$0" record -o "$1" true"#;
    let memlive = Command::new("/bin/sh").args(["-c", script, MEMLIVE, &dir.path("limited")]).output().unwrap();
    let said = String::from_utf8_lossy(&memlive.stderr);
    assert!(!memlive.status.success() && said.contains("ulimit -f"), "{said}");
}

/// A program that can have 256 MiB of addresses, and needs most of them. It says
/// how many of its blocks it did not get.
const LITTLE_ROOM: &str = r#"
#include <malloc.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
static void *work(void *size) {
    long failed = 0;
    for (int i = 0; i < 100; i++) {
        char *volatile p = malloc((size_t)size);
        if (p) p[0] = 1; else failed++;
        free(p);
    }
    return (void *)failed;
}
int main(void) {
    struct rlimit most = {256 << 20, 256 << 20};
    mallopt(M_ARENA_MAX, 1);
    if (setrlimit(RLIMIT_AS, &most)) perror("setrlimit");
    puts("ready");
    fflush(stdout);
    getchar();
    printf("%ld of 100 large blocks not given\n", (long)work((void *)(200L << 20)));
    pthread_attr_t small;
    pthread_attr_init(&small);
    pthread_attr_setstacksize(&small, 256 << 10);
    pthread_t threads[8];
    long failed = 0;
    for (int i = 0; i < 8; i++)
        if (pthread_create(&threads[i], &small, work, (void *)(20L << 20))) return 1;
    for (int i = 0; i < 8; i++) {
        void *of_one;
        pthread_join(threads[i], &of_one);
        failed += (long)of_one;
    }
    printf("%ld of 800 smaller ones not given\n", failed);
    return 0;
}
"#;

/// The agent takes addresses of the program's for the records of its threads. A
/// program with a limit on them (`ulimit -v`) keeps nearly all, and is recorded.
#[test]
fn a_program_with_a_limit_on_its_addresses() {
    let dir = Dir::new("addresses");
    let source = dir.file("room.c", LITTLE_ROOM);
    if !dir.build("gcc", &["-O1", "-pthread", "-o", "room", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let room = dir.path("room");
    let did = same(&dir, &EVERY_WAY, &[&room]);
    assert!(did.output.contains("\n0 of 100") && did.output.contains("\n0 of 800"), "{}", did.output);
    same_attached(&dir, &[&room]);
    // The limit holds from the program's start.
    let limited = ["/bin/sh", "-c", r#"ulimit -v 262144; exec "$0""#, &room];
    let (_, said) = recorded(&dir, How::Recorded, &limited);
    assert!(allocations(&said) >= 900, "the program is not recorded:\n{said}");
}

/// How many allocations of the program's memlive reports.
fn allocations(said: &str) -> u32 {
    let mut before = said.split(" allocations");
    before.find_map(|text| text.rsplit(' ').next()?.parse().ok()).unwrap_or(0)
}

/// A program that locks its memory, as databases and real-time programs do, so
/// that all of it is in RAM. It says whether that is more than it asked for.
const LOCKS_MEMORY: &str = r#"
#include <malloc.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#define THREADS 40
static pthread_barrier_t all;
static void *work(void *arg) {
    for (int i = 0; i < 1000; i++) {
        void *volatile p = malloc(100);
        free(p);
    }
    pthread_barrier_wait(&all);
    pthread_barrier_wait(&all);
    return arg;
}
static long locked(void) {
    char line[200];
    long kb = -1;
    FILE *f = fopen("/proc/self/status", "r");
    while (fgets(line, sizeof line, f)) sscanf(line, "VmLck: %ld", &kb);
    fclose(f);
    return kb;
}
int main(void) {
    mallopt(M_ARENA_MAX, 1);
    if (mlockall(MCL_CURRENT | MCL_FUTURE)) perror("mlockall");
    puts("ready");
    fflush(stdout);
    getchar();
    pthread_barrier_init(&all, 0, THREADS + 1);
    pthread_attr_t small;
    pthread_attr_init(&small);
    pthread_attr_setstacksize(&small, 256 << 10);
    pthread_t threads[THREADS];
    for (int i = 0; i < THREADS; i++) pthread_create(&threads[i], &small, work, 0);
    pthread_barrier_wait(&all);
    long kb = locked();
    pthread_barrier_wait(&all);
    for (int i = 0; i < THREADS; i++) pthread_join(threads[i], 0);
    if (kb > 0 && kb < 32 << 10) puts("little is locked");
    else printf("%ld KiB are locked\n", kb);
    return 0;
}
"#;

/// The agent's memory does not all go into RAM with that of the program: neither
/// what is mapped as the program locks its own, nor what its threads need later.
#[test]
fn a_program_that_locks_its_memory() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return skip(Need::Root, "a program may lock all its memory as root (run the test binary with sudo)");
    }
    let dir = Dir::for_root("locks-memory");
    let source = dir.file("locks.c", LOCKS_MEMORY);
    if !dir.build("gcc", &["-O1", "-pthread", "-o", "locks", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let program = dir.path("locks");
    let did = same(&dir, &EVERY_WAY, &[&program]);
    assert_eq!(did.output, "ready\nlittle is locked\n");
    same_attached(&dir, &[&program]);
}

/// A program whose threads each allocate enough to fill a ring of the agent's
/// several times. They stay until all have.
const MANY_THREADS: &str = r#"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#define THREADS 100
static pthread_barrier_t all;
static void *work(void *arg) {
    for (int i = 0; i < 10000; i++) {
        void *volatile p = malloc(100);
        free(p);
    }
    pthread_barrier_wait(&all);
    return arg;
}
int main(void) {
    pthread_attr_t small;
    pthread_attr_init(&small);
    pthread_attr_setstacksize(&small, 256 << 10);
    pthread_barrier_init(&all, 0, THREADS + 1);
    puts("ready");
    fflush(stdout);
    getchar();
    for (int i = 0; i < THREADS; i++) {
        pthread_t t;
        if (pthread_create(&t, &small, work, 0)) return 1;
    }
    pthread_barrier_wait(&all);
    puts("done");
    return 0;
}
"#;

/// The kernel ends a program of a container (a control group) that has more
/// memory than the container's limit. The records that wait for memlive count as
/// the program's memory.
#[test]
fn a_program_in_a_small_container() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return skip(Need::Root, "memlive attaches to a running program as root (run the test binary with sudo)");
    }
    // systemd puts it there, for root.
    let dir = Dir::for_root("small");
    let source = dir.file("threads.c", MANY_THREADS);
    if !dir.build("gcc", &["-O1", "-pthread", "-o", "threads", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    // It puts itself into the control group, and then becomes the program.
    let limited = ["systemd-run", "--scope", "--collect", "-q", "-p", "MemoryMax=48M", "-p", "MemorySwapMax=0"];
    if !Command::new(limited[0]).args(&limited[1..]).arg("true").status().is_ok_and(|s| s.success()) {
        return skip(Need::System, "systemd-run cannot start a program with a limit on its memory");
    }
    let threads = dir.path("threads");
    let program = [&limited[..], &[&threads]].concat();
    same_attached(&dir, &program);
}

/// A program under a seccomp filter as container runtimes install them: system
/// calls that the filter does not know (from 335 on) fail with EPERM.
#[cfg(target_arch = "x86_64")]
const SANDBOXED: &str = r#"
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
int main(void) {
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 335, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {sizeof filter / sizeof *filter, filter};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program)) {
        perror("seccomp");
        return 1;
    }
    puts("ready");
    fflush(stdout);
    getchar();
    for (int i = 0; i < 1000; i++) {
        void *volatile p = malloc(100);
        free(p);
    }
    puts("done");
    return 5;
}
"#;

/// A program that gives up the system calls it does not need, as servers do before
/// they talk to anyone, and then starts threads. The kernel ends it if any other
/// call is made.
const GIVES_UP_CALLS: &str = r#"
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#define THREADS 12
static const int needed[] = {
    SYS_brk, SYS_clock_gettime, SYS_clock_nanosleep, SYS_clone, SYS_clone3, SYS_close, SYS_exit, SYS_exit_group,
    SYS_futex, SYS_fstat, SYS_getpid, SYS_getrandom, SYS_gettid, SYS_lseek, SYS_madvise, SYS_mmap, SYS_mprotect,
    SYS_mremap, SYS_munmap, SYS_newfstatat, SYS_openat, SYS_prctl, SYS_read, SYS_restart_syscall, SYS_rseq,
    SYS_rt_sigaction, SYS_rt_sigprocmask, SYS_rt_sigreturn, SYS_sched_getaffinity, SYS_sched_yield,
    SYS_set_robust_list, SYS_tgkill, SYS_write,
};
static pthread_barrier_t all;
static void *work(void *arg) {
    for (int i = 0; i < 1000; i++) {
        void *volatile p = malloc(100);
        free(p);
    }
    pthread_barrier_wait(&all);
    return arg;
}
int main(void) {
    enum { CALLS = sizeof needed / sizeof *needed };
    struct sock_filter filter[CALLS + 3];
    filter[0] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    for (int i = 0; i < CALLS; i++)
        filter[1 + i] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, needed[i], CALLS - i, 0);
    filter[1 + CALLS] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    filter[2 + CALLS] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    struct sock_fprog program = {CALLS + 3, filter};
    pthread_barrier_init(&all, 0, THREADS + 1);
    puts("ready");
    fflush(stdout);
    getchar();
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program)) {
        perror("seccomp");
        return 1;
    }
    pthread_t threads[THREADS];
    for (int i = 0; i < THREADS; i++)
        if (pthread_create(&threads[i], 0, work, 0)) return 1;
    pthread_barrier_wait(&all);
    for (int i = 0; i < THREADS; i++) pthread_join(threads[i], 0);
    puts("done");
    return 5;
}
"#;

/// The agent maps memory as threads start, and makes no other calls for that than
/// malloc does.
#[test]
fn a_program_that_gives_up_system_calls() {
    let dir = Dir::new("gives-up");
    let source = dir.file("gives_up.c", GIVES_UP_CALLS);
    if !dir.build("gcc", &["-O1", "-pthread", "-o", "gives_up", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let program = dir.path("gives_up");
    let did = same(&dir, &EVERY_WAY, &[&program]);
    assert_eq!((did.output.as_str(), did.errors.as_str(), did.status), ("ready\ndone\n", "", 5));
    same_attached(&dir, &[&program]);
}

/// The kernel makes a system call of its own in a program as a function with a
/// probe returns, and some kernels ask the program's filter about it, which ends
/// the program. memlive puts no probes on it there, and says why.
#[test]
#[cfg(target_arch = "x86_64")]
fn a_program_under_a_seccomp_filter() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return skip(Need::Root, "memlive attaches to a running program as root (run the test binary with sudo)");
    }
    let dir = Dir::new("sandboxed");
    let source = dir.file("sandboxed.c", SANDBOXED);
    if !dir.build("gcc", &["-O1", "-o", "sandboxed", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let program = [dir.path("sandboxed")];
    let program = [program[0].as_str()];
    let (did, said) = recorded(&dir, How::Probed, &program);
    assert_eq!(did, alone(&dir, &program), "memlive:\n{said}");
    assert_eq!((did.output.as_str(), did.status), ("ready\ndone\n", 5));
    let refused = said.contains("allocations are not traced: the program runs under a seccomp filter");
    assert_ne!(refused, allocations(&said) >= 1000, "either traced, or a reason:\n{said}");
}

/// memlive in a container knows its program by another process ID than the
/// kernel's eBPF programs do. Those would see nothing of the program, or take
/// another one for it, so memlive leaves them out, and says so. The agent traces
/// the allocations.
#[test]
fn memlive_in_a_container() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return skip(Need::Root, "a PID namespace of its own needs root (run the test binary with sudo)");
    }
    let dir = Dir::new("inside");
    let source = dir.file("allocates.c", ALLOCATES);
    if !dir.build("gcc", &["-O1", "-o", "allocates", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let inside = |args: &[&str], status: i32| {
        let mut cmd = Command::new("unshare");
        cmd.args(["--pid", "--fork", "--mount-proc", MEMLIVE]).args(args).stdin(Stdio::null());
        let out = cmd.output().expect("starting unshare");
        assert_eq!(as_shell(out.status), status, "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        [out.stdout, out.stderr].map(|text| String::from_utf8(text).unwrap())
    };
    let program = dir.path("allocates");
    let [_, said] = inside(&["record", "-o", &dir.path("inside.mlvr"), "--", &program], 5);
    assert!(said.contains("no eBPF in a container or WSL 2") && allocations(&said) >= 1000, "{said}");
    // The agent cannot trace a static program, and here nothing else can.
    if dir.build("gcc", &["-O1", "-static", "-o", "static", &source]) {
        let [_, said] = inside(&["record", "-o", &dir.path("static.mlvr"), "--", &dir.path("static")], 5);
        assert!(said.contains("memlive cannot use the agent: the program is statically linked"), "{said}");
        assert!(said.contains("allocations are not traced: memlive needs eBPF"), "{said}");
    }
    // --via ebpf asks for nothing else.
    let mut cmd = Command::new("unshare");
    cmd.args(["--pid", "--fork", "--mount-proc", MEMLIVE, "record", "--via", "ebpf", "-o"]);
    let out = cmd.arg(dir.path("ebpf.mlvr")).args(["--", &program]).stdin(Stdio::null()).output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && said.contains("memlive runs in a container"), "{said}");
    let [checks, _] = inside(&["doctor"], 0);
    assert!(checks.contains("memlive runs in a container"), "{checks}");
    // Outside, it uses eBPF.
    let (_, said) = recorded(&dir, How::Recorded, &[&program]);
    assert!(said.contains("eBPF + agent"), "{said}");
}

// ----- the loader's locks --------------------------------------------------------

/// A thread that holds a lock of the dynamic loader's, and waits for another one
/// that allocates: in a callback of `dl_iterate_phdr`, and while a library is
/// opened, whose constructor calls back.
const LOCKS: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
static sem_t held, allocated;
static void *allocates(void *arg) {
    for (int i = 0; i < 2; i++) {
        sem_wait(&held);
        void *volatile p = i ? calloc(1, 100) : malloc(100);
        free(p);
        sem_post(&allocated);
    }
    return arg;
}
void wait_for_the_other(void) {
    sem_post(&held);
    sem_wait(&allocated);
}
static int visit(struct dl_phdr_info *info, size_t size, void *data) {
    wait_for_the_other();
    return 1;
}
int main(int argc, char **argv) {
    pthread_t t;
    sem_init(&held, 0, 0);
    sem_init(&allocated, 0, 0);
    puts("ready");
    fflush(stdout);
    getchar();
    pthread_create(&t, NULL, allocates, NULL);
    dl_iterate_phdr(visit, NULL);
    void *library = dlopen(argv[1], RTLD_NOW);
    if (!library) puts(dlerror());
    pthread_join(t, NULL);
    puts("done");
    return 0;
}
"#;

const CONSTRUCTOR: &str = "void wait_for_the_other(void);\n\
                           __attribute__((constructor)) static void opened(void) { wait_for_the_other(); }\n";

/// malloc takes no lock of the dynamic loader's, and neither does the agent as it
/// walks the stack of a call.
#[test]
fn a_thread_allocates_while_another_holds_the_loaders_locks() {
    // SAFETY: looks a function of the C library up by its name.
    if unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"_dl_find_object".as_ptr()) }.is_null() {
        return skip(Need::Platform, "this C library cannot name the library of an address without a lock");
    }
    let dir = Dir::new("locks");
    let (source, library) = (dir.file("locks.c", LOCKS), dir.file("constructor.c", CONSTRUCTOR));
    if !dir.build("gcc", &["-O1", "-pthread", "-rdynamic", "-o", "locks", &source])
        || !dir.build("gcc", &["-shared", "-fPIC", "-o", "constructor.so", &library])
    {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let program = [&dir.path("locks")[..], &dir.path("constructor.so")];
    let did = same(&dir, &EVERY_WAY, &program);
    assert_eq!((did.output.as_str(), did.status), ("ready\ndone\n", 0));
    same_attached(&dir, &program);
}

// ----- waits ---------------------------------------------------------------------

/// Threads that each wait for something that does not come, in calls that the
/// kernel ends with EINTR when their thread is stopped. Like many programs
/// without signal handlers, this one takes that for a failure, and ends.
#[cfg(target_arch = "x86_64")]
const WAITS: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <linux/aio_abi.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>
static struct epoll_event event;
static char byte;
static sigset_t set;
static int a_socket(void) {
    int two[2];
    struct timeval limit = {60, 0};
    socketpair(AF_UNIX, SOCK_STREAM, 0, two);
    setsockopt(two[0], SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
    return two[0];
}
static aio_context_t a_context(void) {
    aio_context_t c = 0;
    syscall(SYS_io_setup, 8, &c);
    return c;
}
static struct io_event io;
#define WAIT(name, call)                                                 \
    static void *wait_##name(void *arg) {                                \
        long r = (long)(call);                                           \
        fprintf(stderr, #name " returned %ld: %s\n", r, strerror(errno)); \
        _exit(3);                                                        \
        return arg;                                                      \
    }
WAIT(epoll_wait, epoll_wait(epoll_create1(0), &event, 1, -1))
WAIT(epoll_wait_for_a_minute, epoll_wait(epoll_create1(0), &event, 1, 60000))
WAIT(epoll_pwait, epoll_pwait(epoll_create1(0), &event, 1, -1, &set))
WAIT(sigwaitinfo, sigwaitinfo(&set, NULL))
WAIT(io_getevents, syscall(SYS_io_getevents, a_context(), 1, 1, &io, NULL))
WAIT(recv, recv(a_socket(), &byte, 1, 0))
WAIT(read, read(a_socket(), &byte, 1))
int main(void) {
    void *(*waits[])(void *) = {wait_epoll_wait, wait_epoll_wait_for_a_minute, wait_epoll_pwait, wait_sigwaitinfo,
                                wait_io_getevents, wait_recv, wait_read};
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    for (size_t i = 0; i < sizeof waits / sizeof *waits; i++) {
        pthread_t t;
        pthread_create(&t, NULL, waits[i], NULL);
    }
    usleep(100000);
    puts("ready");
    fflush(stdout);
    getchar();
    for (int i = 0; i < 100; i++) {
        void *volatile p = malloc(100);
        free(p);
        usleep(2000);
    }
    puts("done");
    return 0;
}
"#;

/// memlive stops the threads of a program when it attaches, and once the program
/// ends, to look for leaks. Their waits go on afterwards. On aarch64 the kernel
/// offers no way to have them made again.
#[cfg(target_arch = "x86_64")]
#[test]
fn the_waits_of_a_program_go_on() {
    let dir = Dir::new("waits");
    let source = dir.file("waits.c", WAITS);
    if !dir.build("gcc", &["-O1", "-pthread", "-o", "waits", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let did = same(&dir, &EVERY_WAY, &[&dir.path("waits")]);
    assert_eq!((did.output.as_str(), did.errors.as_str(), did.status), ("ready\ndone\n", "", 0));
    same_attached(&dir, &[&dir.path("waits")]);
}

// ----- errno ---------------------------------------------------------------------

/// A program that looks at errno after each call of free, and after each call
/// of malloc that fails. It works for a second and a half, resting in between,
/// and says how long its longest thousand calls took, in milliseconds.
const ERRNO: &str = r#"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}
int main(void) {
    int in_free = 0, in_malloc = 0;
    double start = now(), longest = 0;
    while (now() - start < 1500) {
        double before = now();
        for (int i = 0; i < 333; i++) {
            void *p = malloc(16);
            errno = 0;
            free(p);
            in_free += errno != 0;
            errno = 0;
            in_malloc += malloc(PTRDIFF_MAX + (size_t)i + 1) != NULL || errno != ENOMEM;
        }
        double took = now() - before;
        if (took > longest) longest = took;
        nanosleep(&(struct timespec){0, 1000000}, NULL);
    }
    printf("%d %d %d\n", in_free, in_malloc, (int)longest);
    return 0;
}
"#;

/// The agent's own system calls leave the program's errno alone. A program
/// reads it after a malloc that failed, and may look at that of an earlier call
/// after a free. memlive is held up for a quarter of a second at a time here,
/// as on a busy machine, until the program waits for room to write its records:
/// that wait times out.
#[test]
fn errno_is_the_programs_own() {
    let dir = Dir::new("errno");
    let source = dir.file("errno.c", ERRNO);
    if !dir.build("gcc", &["-O1", "-fno-builtin", "-o", "errno", &source]) {
        return skip(Need::Gcc, "gcc could not build the program");
    }
    let files = Files::new(&dir);
    let mut cmd = Command::new(MEMLIVE);
    files.shell(cmd.arg("record").arg("-o").arg(&files.recording).arg("--"), EXEC, &[&dir.path("errno")]);
    let mut memlive = Reap(cmd.stdin(Stdio::null()).stderr(Stdio::null()).spawn().expect("starting memlive"));
    for _ in 0..3 {
        std::thread::sleep(Duration::from_millis(200));
        let pid = memlive.0.id() as i32;
        // SAFETY: signals to the test's own child, which it has not reaped.
        unsafe { libc::kill(pid, libc::SIGSTOP) };
        std::thread::sleep(Duration::from_millis(250));
        // SAFETY: the same.
        unsafe { libc::kill(pid, libc::SIGCONT) };
    }
    assert!(memlive.wait("memlive").success());
    let said = files.did(0).output;
    let counts: Vec<u32> = said.split_whitespace().filter_map(|n| n.parse().ok()).collect();
    let [in_free, in_malloc, longest] = counts[..] else { panic!("the program said {said:?}") };
    assert!(longest >= 50, "the program never waited for memlive (its longest calls took {longest} ms)");
    assert_eq!((in_free, in_malloc), (0, 0), "calls of free that changed errno, and failed mallocs that lost it");
}
