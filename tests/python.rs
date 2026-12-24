//! The functions of Python programs, by name, in recordings. Python itself is the
//! measure: `tracemalloc` tells for each object on which lines it was allocated. The
//! scripts are gone by the time their recordings are read.
//!
//! memlive knows the functions of Python 3.13 and later.
#![cfg(feature = "collect")]

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use mlv_core::Model;
use mlv_core::stacks::StackRef;
use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, is_root, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// Functions of many kinds, each of which allocates large and small objects. For each
/// object that it keeps, the script writes down the address, the size, and the call stack
/// that allocated it: function, file and line of each frame.
///
/// An object of bytes lies in a block of its own, whose address Python tells.
const SHAPES: &str = r#"
import ctypes, functools, os, sys, threading, tracemalloc

kept, said = [], []

def write_down(address, size, frame, lines=None):
    stack = []
    while frame:
        stack.append((frame.f_code.co_qualname, frame.f_code.co_filename, frame.f_lineno))
        frame = frame.f_back
    # tracemalloc keeps the innermost 64, with the lines that ran at the allocation.
    if lines:
        assert [f.filename for f in lines] == [file for _, file, _ in stack][: len(lines)]
        stack = [(function, file, f.lineno) for (function, file, _), f in zip(stack, lines)]
    said.append("\t".join(map(str, [address, size, *(part for frame in stack for part in frame)])))

def keep(block):
    kept.append(block)
    lines = list(reversed(tracemalloc.get_object_traceback(block)))
    write_down(id(block), sys.getsizeof(block), sys._getframe(1), lines)

def plain():
    keep(bytes(600)); keep(bytes(60))

class Row:
    def __init__(self):
        keep(bytes(601)); keep(bytes(61))

    @classmethod
    def made(cls):
        return cls()

def decorated(function):
    @functools.wraps(function)
    def wrapper(*args):
        keep(bytes(602))
        return function(*args)
    return wrapper

@decorated
def behind_a_decorator():
    keep(bytes(603))

def generates():
    for n in 604, 605:
        keep(bytes(n))
        yield n

async def awaited():
    keep(bytes(606))

def drives():
    for n in generates():
        keep(bytes(n + 10))
    try:
        awaited().send(None)
    except StopIteration:
        keep(bytes(607))

def over_several_lines():
    keep(
        bytes(
            608
        )
    )

def deep(n):
    if n:
        return deep(n - 1)
    keep(bytes(609))

libc = ctypes.CDLL(None)
libc.malloc.restype = ctypes.c_void_p

def called_by_c():
    compare = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)(lambda a, b: keep(bytes(610)) or 0)
    libc.qsort(ctypes.create_string_buffer(8), 2, 4, compare)
    sorted(range(2), key=lambda i: keep(bytes(611)) or i)

exec(compile("def made():\n    keep(bytes(612))\n", "made here", "exec"))

def everything():
    plain(); Row.made(); behind_a_decorator(); drives(); over_several_lines(); deep(70); called_by_c(); made()

def without_the_lock():
    # Python lets other threads run while a C function works.
    write_down(libc.malloc(701), 701, sys._getframe())

tracemalloc.start(64)
threads = [threading.Thread(target=everything) for _ in range(3)]
for thread in threads:
    thread.start()
everything()
for thread in threads:
    thread.join()
without_the_lock()
with open(sys.argv[1], "w") as out:
    out.write("\n".join(said))
os._exit(0)
"#;

/// A library that damages a word of the interpreter, allocates, and puts the word back. The
/// interpreter never notices: a program with such a bug can go on for long.
const DAMAGE: &str = r#"
#define _GNU_SOURCE
#include <malloc.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

static void allocate(void) {
    for (int i = 0; i < 20; i++) {
        void *volatile block = malloc(700 + i);
        free(block);
    }
}

void write_there(size_t *word, size_t bad) {
    size_t good = *word;
    *word = bad;
    allocate();
    *word = good;
}

/* Lets the word point to a copy of what it points to, which is as good. Then the memory of
   the copy goes. Returns whether it did. */
int free_there(size_t *word, int how) {
    size_t good = *word, size = how == 1 || how > 3 ? 64 << 20 : 100000;
    char *block = how == 0 ? mmap(0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) : malloc(size);
    char *copy = (char *)((size_t)(block + size - 8192) & -4096);
    memcpy(copy, (void *)(good & -8), 256);
    *word = (size_t)copy | (good & 7);
    allocate();
    switch (how) {
    case 0: munmap(block, size); break;
    case 1: free(block); break;                     /* It had a mapping of its own. */
    case 2: free(block); malloc_trim(0); break;     /* It was the end of the heap. */
    case 3: mprotect(copy, 4096, PROT_NONE); break;
    case 4: block = realloc(block, 40 << 20); break; /* Its mapping lost the end. */
    case 5:                                         /* It has no room to grow, so it moved. */
        mmap(block - 16 + size + 4096, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        block = realloc(block, 80 << 20);
        break;
    }
    allocate();
    *word = good;
    unsigned char there;
    int went = how == 3 ? mprotect(copy, 4096, PROT_READ | PROT_WRITE) == 0 : mincore(copy, 1, &there) != 0;
    if (how > 2) free(block);
    return went;
}
"#;

/// A function that damages each pointer that leads to the names of the functions, in every
/// way, and one that allocates once all is right again.
const DAMAGED: &str = r#"
import ctypes, mmap, os, sys

damage = ctypes.PyDLL(sys.argv[1])
damage.write_there.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
damage.free_there.argtypes = [ctypes.c_size_t, ctypes.c_int]

def read(at):
    return ctypes.c_size_t.from_address(at).value

# Where the interpreter publishes where it has what: of a thread, a frame and a code object.
published = {13: (22, 23, 29, 30, 31, 35, 36), 14: (25, 26, 32, 33, 34, 40, 41), 15: (25, 26, 40, 41, 42, 48, 49)}
runtime = ctypes.addressof(ctypes.c_char.in_dll(ctypes.pythonapi, "_PyRuntime"))
offsets = [read(runtime + 8 * at) for at in published[sys.version_info[1]]]
INTERPRETER, FRAME, PREVIOUS, CODE, INSTRUCTION, FILE, NAME = offsets

ctypes.pythonapi.PyThreadState_GetUnchecked.restype = ctypes.c_size_t
state = ctypes.pythonapi.PyThreadState_GetUnchecked()
libc = ctypes.CDLL(None)
libc.mmap.restype = ctypes.c_size_t
closed = libc.mmap(None, ctypes.c_size_t(4096), 0, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, -1, ctypes.c_long(0))

def damaged():
    # The frame of `read` is the first, and leads to the one of this function.
    here = read(read(state + FRAME) + PREVIOUS)
    above = read(here + PREVIOUS)
    code = read(above + CODE) & ~7
    frames = [state + FRAME, here + PREVIOUS, above + PREVIOUS, above + CODE]
    for at in [*frames, state + INTERPRETER, above + INSTRUCTION, code + FILE, code + NAME]:
        for bad in 0, 8, 0x1003, 0x7ffffffff000, 0xdeadbeefdeadbee8, 2**64 - 8, closed, closed - 8, at, id("text"):
            damage.write_there(at, bad)
    return [how for at in frames for how in range(6) if not damage.free_there(at, how)]

def afterwards():
    return bytes(5000)

"#;

/// The largest object that Python keeps in memory of its own.
const SMALL: u64 = 512;

/// A directory of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-python-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }

    /// The file `name` with `text` in it.
    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    /// A library built from the C code `source`. Skips the test if there is no compiler.
    fn library(&self, source: &str) -> Option<PathBuf> {
        let (source, library) = (self.file("library.c", source), self.0.join("library.so"));
        let built = Command::new("gcc").args(["-O1", "-shared", "-fPIC", "-o"]).arg(&library).arg(&source).status();
        if built.is_ok_and(|s| s.success()) {
            return Some(library);
        }
        skip(Need::Gcc, "gcc could not build the library");
        None
    }

    /// How the function `function` of the script `name` in here reads as a site.
    fn site(&self, function: &str, name: &str) -> String {
        format!("{function} {name} ({})", self.0.display())
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether python3 is one whose functions memlive knows. Skips the test otherwise.
fn is_known_python() -> bool {
    if !mlv_trace::agent::built_in() {
        skip(Need::Agent, "memlive was built without the preload agent");
        return false;
    }
    let newer = "import sys; sys.exit(sys.version_info < (3, 13))";
    if Command::new("python3").args(["-c", newer]).stderr(Stdio::null()).status().is_ok_and(|s| s.success()) {
        return true;
    }
    skip(Need::Python3, "there is no python3 here, or it is older than 3.13");
    false
}

/// memlive. As root it works for root here, and not for the person who ran sudo.
fn memlive() -> Command {
    let mut memlive = Command::new(MEMLIVE);
    for var in ["SUDO_UID", "SUDO_GID", "PKEXEC_UID", "DOAS_USER"] {
        memlive.env_remove(var);
    }
    memlive
}

/// The model at the end of the recording at `path`.
fn replayed(path: &Path) -> Model {
    let mut player = mlv_format::Player::new(mlv_format::Reader::open(path).expect("opening the recording"));
    player.seek_index(player.total_events()).expect("replaying to the end");
    player.model().clone()
}

/// Records `python3` with `python`, a script first unless it is an option, and with `args`
/// for memlive. The script is removed before the recording is read. Gives the model at the
/// end of the recording, and what memlive printed.
fn recorded(dir: &Dir, args: &[&str], python: &[&OsStr]) -> (Model, String) {
    let recording = dir.0.join("r.mlvr");
    let _ = std::fs::remove_file(&recording);
    let mut memlive = memlive();
    memlive.arg("record").args(args).arg("-o").arg(&recording).args(["--", "python3"]).args(python);
    // What somebody set for their own programs of Python.
    memlive.env_remove("PYTHONMALLOC").stdin(Stdio::null());
    let out = memlive.output().expect("starting memlive");
    let printed = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    assert!(out.status.success(), "{printed}");
    let _ = std::fs::remove_file(python[0]);
    (replayed(&recording), printed)
}

/// The functions of Python in a stack, each with its file and its line.
fn functions(stack: StackRef<'_>) -> Vec<(String, String, u32)> {
    let of_python = stack.lines().filter(|l| stack.is_python(l.frame));
    of_python.map(|l| (l.function.to_string(), l.file.map(|f| f.to_string()).unwrap_or_default(), l.line)).collect()
}

/// The live bytes of each site.
fn bytes_per_site(model: &Model) -> HashMap<String, u64> {
    let mut sites = HashMap::new();
    for (_, block) in model.heap().allocations() {
        let site = model.heap().stack(block.stack).and_then(|st| st.site_name()).unwrap_or_default();
        *sites.entry(site.into_owned()).or_default() += block.size;
    }
    sites
}

/// The sites that are a C function of the interpreter, those without a live block too.
fn c_functions_of_python(model: &Model) -> Vec<String> {
    let starts = ["Py", "_Py", "python3", "libpython3"];
    let stacks = model.heap().sites().keys().filter_map(|&id| model.heap().stack(id));
    stacks
        .filter_map(|stack| stack.site_name().map(|name| name.into_owned()))
        .filter(|site| starts.iter().any(|s| site.starts_with(s)) && site != "Python itself")
        .collect()
}

/// Every object has the call stack that Python tells, in threads, generators and coroutines,
/// through C functions that call back, and where the thread had let go of Python's lock.
/// The small ones are there only with `--python-objects`.
#[test]
fn every_object_has_the_call_stack_that_python_tells() {
    if !is_known_python() {
        return;
    }
    let dir = Dir::new("shapes");
    let said = dir.0.join("said");
    for all_objects in [false, true] {
        let script = dir.file("shapes.py", SHAPES);
        let args = if all_objects { &["--python-objects"][..] } else { &[] };
        let (model, _) = recorded(&dir, args, &[script.as_os_str(), said.as_os_str()]);
        let heap = model.heap();
        assert!(heap.is_of_python());
        assert_eq!(model.ledger().has_python_objects(), all_objects);
        let blocks: HashMap<u64, _> = heap.allocations().collect();
        let mut seen = HashSet::new();
        for line in std::fs::read_to_string(&said).unwrap().lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            let (address, size): (u64, u64) = (fields[0].parse().unwrap(), fields[1].parse().unwrap());
            let told: Vec<(String, String, u32)> =
                fields[2..].chunks(3).map(|f| (f[0].into(), f[1].into(), f[2].parse().unwrap())).collect();
            let Some(block) = blocks.get(&address) else {
                assert!(size <= SMALL && !all_objects, "{size} bytes of {told:?} are not there");
                continue;
            };
            assert!(size > SMALL || all_objects, "a small object is a block of malloc: {told:?}");
            assert_eq!(block.size, size, "{told:?}");
            let stack = heap.stack(block.stack).unwrap();
            assert_eq!(functions(stack), told[..told.len().min(64)]);
            let (function, file, _) = &told[0];
            let site = if *file == "made here" { "made made here".into() } else { dir.site(function, "shapes.py") };
            assert_eq!(stack.site_name().as_deref(), Some(&*site));
            seen.insert((told[0].0.clone(), size));
        }
        // Sixteen large ones, and two small ones.
        assert_eq!(seen.len(), if all_objects { 18 } else { 16 }, "{seen:?}");
        assert_eq!(c_functions_of_python(&model), [""; 0]);
    }
}

/// The bytes of each function are those that it allocated. What Python allocated while none
/// of its functions ran is one site, and no site is one of its C functions.
#[test]
fn a_function_has_the_bytes_that_it_allocated() {
    if !is_known_python() {
        return;
    }
    let dir = Dir::new("bytes");
    let script = "import os\n\
                  kept = [None] * 150\n\
                  def load():\n    for i in range(100): kept[i] = bytes(10_000)\n\
                  def parse():\n    for i in range(100, 150): kept[i] = bytes(20_000 - 33)\n\
                  load(); parse(); os._exit(0)\n";
    let (model, _) = recorded(&dir, &[], &[dir.file("rows.py", script).as_os_str()]);
    let sites = bytes_per_site(&model);
    let bytes = |site: &str| sites.get(site).copied().unwrap_or_default();
    assert_eq!(bytes(&dir.site("load", "rows.py")), 100 * 10_033, "{sites:?}");
    assert_eq!(bytes(&dir.site("parse", "rows.py")), 50 * 20_000, "{sites:?}");
    assert!(bytes("Python itself") > 100_000, "{sites:?}");
    assert_eq!(c_functions_of_python(&model), [""; 0]);
}

/// A script that ends at once has its names, in what memlive prints too.
#[test]
fn a_script_that_ends_at_once_has_its_names() {
    if !is_known_python() {
        return;
    }
    let dir = Dir::new("short");
    let script = "import os\ndef fetch():\n    return bytes(1 << 20)\nblock = fetch()\nos._exit(0)";
    let (_, printed) = recorded(&dir, &[], &["-IS", "-c", script].map(OsStr::new));
    assert!(printed.contains("fetch <string>:3"), "{printed}");
}

/// A C library of the program's own, beside the script, is a part of the program: its
/// function is the site. The functions of Python that called it are in the stack.
#[test]
fn a_c_function_of_the_program_is_a_site() {
    if !is_known_python() {
        return;
    }
    let dir = Dir::new("library");
    let source = "#include <stdlib.h>\nvoid *make_index(int n) { return calloc(n, 8); }\n";
    let Some(library) = dir.library(source) else { return };
    // The names of the library's functions are read while the program runs.
    let script = "import ctypes, sys, time\n\
                  fast = ctypes.CDLL(sys.argv[1])\n\
                  def index():\n    fast.make_index(5000)\n\
                  index(); time.sleep(2)\n";
    let (model, _) = recorded(&dir, &[], &[dir.file("app.py", script).as_os_str(), library.as_os_str()]);
    let heap = model.heap();
    let (_, block) = heap.allocations().find(|(_, block)| block.size == 40_000).expect("the block of the library");
    let stack = heap.stack(block.stack).unwrap();
    assert_eq!(stack.site(), Some("make_index"));
    let names: Vec<String> = functions(stack).into_iter().map(|(function, ..)| function).collect();
    assert_eq!(names, ["index", "<module>"]);
}

/// A bug in a library can damage the interpreter's memory, and the program goes on as long as
/// the interpreter does not come to it. With memlive it goes on as well, and the names are
/// back once the memory is right again.
#[test]
fn a_program_with_a_damaged_interpreter_goes_on() {
    if !is_known_python() {
        return;
    }
    let dir = Dir::new("damaged");
    let Some(library) = dir.library(DAMAGE) else { return };
    let once = "assert not damaged(), 'some of the memory is still there'\nkept = afterwards()\nos._exit(0)\n";
    let script = dir.file("damaged.py", &[DAMAGED, once].concat());
    let (model, _) = recorded(&dir, &[], &[script.as_os_str(), library.as_os_str()]);
    let sites = bytes_per_site(&model);
    assert_eq!(sites.get(&dir.site("afterwards", "damaged.py")), Some(&5033), "{sites:?}");
}

/// The children of a program have the names of their functions, those that start a new
/// Python too.
#[test]
fn child_processes_have_their_names() {
    if is_root() {
        return skip(Need::User, "as root, memlive traces the children with eBPF");
    }
    if !is_known_python() {
        return;
    }
    let dir = Dir::new("children");
    // memlive can miss a child that ends within a tenth of a second.
    let script = "import multiprocessing, os, time\n\
                  def work(size):\n    kept = bytes(size)\n    time.sleep(1)\n    os._exit(0)\n\
                  if __name__ == '__main__':\n    \
                      for method, size in ('fork', 100_000), ('spawn', 200_000):\n        \
                          child = multiprocessing.get_context(method).Process(target=work, args=(size,))\n        \
                          child.start()\n        \
                          child.join()\n";
    let (script, recording) = (dir.file("pool.py", script), dir.0.join("r.mlvr"));
    let mut memlive = memlive();
    memlive.args(["run", "-f", "--record"]).arg(&recording).args(["--", "python3"]).arg(&script);
    memlive.env("MEMLIVE_GRAPHICS", "off").env("TERM", "xterm-256color");
    let mut terminal = Terminal::start(&mut memlive, (120, 40), Duration::from_secs(60));
    terminal.until("the program has ended", |screen| screen.text().contains("exited"));
    terminal.write(b"q");
    terminal.ends();
    std::fs::remove_file(&script).unwrap();
    let mut found = Vec::new();
    for file in std::fs::read_dir(&dir.0).unwrap().flatten() {
        if file.file_name().to_string_lossy().starts_with("r-") {
            found.extend(bytes_per_site(&replayed(&file.path())).remove(&dir.site("work", "pool.py")));
        }
    }
    found.sort();
    assert_eq!(found, [100_033, 200_033]);
}

/// A process killed and reaped when dropped.
struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts `python3` with `python`, a script that says when it is ready and never ends, and
/// records it for three seconds. The agent is loaded into it. Gives the model at the end of
/// the recording. None if this needs what is not here.
fn attached(dir: &Dir, python: &[&OsStr]) -> Option<Model> {
    if !is_root() {
        skip(Need::Root, "attaching with the agent needs root (run the test binary with sudo)");
        return None;
    }
    let mut program = Reap(Command::new("python3").args(python).stdout(Stdio::piped()).spawn().unwrap());
    let mut line = String::new();
    BufReader::new(program.0.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert_eq!(line, "ready\n");
    let recording = dir.0.join("r.mlvr");
    let mut memlive = memlive();
    memlive.args(["record", "-p", &program.0.id().to_string(), "--duration", "3s", "-o"]).arg(&recording);
    let out = memlive.stdin(Stdio::null()).output().unwrap();
    let printed = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    assert!(out.status.success(), "{printed}");
    let model = replayed(&recording);
    // It goes on without memlive.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(program.0.try_wait().unwrap(), None, "the program has ended: {printed}");
    let method = model.ledger().method().map(|(_, m)| m.to_string()).unwrap_or_default();
    assert!(method.contains("agent (malloc), loaded into the program"), "{method}");
    Some(model)
}

/// The agent loaded into a Python program that runs already tells its functions.
#[test]
fn a_running_program_has_its_names_once_memlive_attaches() {
    if !is_known_python() {
        return;
    }
    let dir = Dir::new("attach");
    let script = "import time\n\
                  kept = [None] * 1000\n\
                  def note(i):\n    kept[i] = bytes(10_000)\n\
                  print('ready', flush=True)\n\
                  while True:\n    for i in range(1000):\n        note(i)\n        time.sleep(0.002)\n";
    let Some(model) = attached(&dir, &[dir.file("serves.py", script).as_os_str()]) else { return };
    let bytes = bytes_per_site(&model).remove(&dir.site("note", "serves.py")).unwrap_or_default();
    assert!(bytes >= 50 * 10_033 && bytes.is_multiple_of(10_033), "{bytes} bytes");
}

/// A running program whose interpreter is damaged again and again goes on, with the agent
/// loaded into it and after it has gone.
#[test]
fn a_running_program_with_a_damaged_interpreter_goes_on() {
    if !is_known_python() {
        return;
    }
    let dir = Dir::new("attach-damaged");
    let Some(library) = dir.library(DAMAGE) else { return };
    // Its pauses are where the agent can be loaded.
    let again = "import time\n\
                 print('ready', flush=True)\n\
                 kept = []\n\
                 while True:\n    damaged()\n    kept.append(afterwards())\n    time.sleep(0.05)\n";
    let script = dir.file("damaged.py", &[DAMAGED, again].concat());
    let Some(model) = attached(&dir, &[script.as_os_str(), library.as_os_str()]) else { return };
    let bytes = bytes_per_site(&model).remove(&dir.site("afterwards", "damaged.py")).unwrap_or_default();
    assert!(bytes >= 2 * 5_033 && bytes.is_multiple_of(5_033), "{bytes} bytes");
}
