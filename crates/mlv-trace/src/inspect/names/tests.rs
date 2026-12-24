use std::cell::Cell;
use std::fs::{File, FileTimes};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use mlv_core::event::{Body, Event, Source};
use mlv_core::names::file_at;
use mlv_core::pages::PAGE_SIZE;
use mlv_core::symbols::{SymbolFinder, SymbolKind};
use mlv_core::vma::{Perms, VmaKind};
use mlv_core::{Model, Vma};
use mlv_proc::target::{MapsRead, read_maps};
use mlv_testkit::elf::with_sections;
use mlv_testkit::programs;

use super::*;

#[unsafe(no_mangle)]
pub static mut MLV_NAMES_DATA: [u64; 4] = [1, 2, 3, 4];

#[unsafe(no_mangle)]
pub static mut MLV_NAMES_ZEROS: [u64; 64] = [0; 64];

mod shop {
    pub static mut ORDERS: [u64; 600] = [0; 600];

    #[inline(never)]
    pub fn open(x: u64) -> u64 {
        x.rotate_left(7)
    }
}

thread_local! {
    static EACH_THREADS: Cell<[u64; 16]> = const { Cell::new([0; 16]) };
}

fn model(maps: impl IntoIterator<Item = Vma>) -> Model {
    let mut model = Model::default();
    maps.into_iter().for_each(|v| model.apply(Event::new(1, Source::ProcPoll, Body::map(v))));
    model
}

/// The mappings of the test program.
fn own_model() -> Model {
    let MapsRead::Live(maps) = read_maps(std::process::id()).unwrap() else { panic!("the test runs") };
    model(maps)
}

/// What the names say of the byte at `at`: the name, how far the byte is from its
/// start, and its size.
fn said(finder: &ElfSymbols, model: &Model, at: u64) -> Option<(String, u64, u64)> {
    let file = file_at(model, model.vma_at(at)?)?;
    let names = finder.names(&MappedFile::of(file)?, 0).unwrap()?;
    let thing = names.thing_around(&names.loaded_at(model, at)?, at, at + 1)?;
    Some((names.name(&thing), at - thing.start, thing.size))
}

fn named(name: &str, by: u64, size: u64) -> Option<(String, u64, u64)> {
    Some((name.to_string(), by, size))
}

/// A byte in a variable or a function has its name, in Rust with the path, wherever
/// the program has loaded the file; `g` finds the same place by that name. What is on
/// the stack or belongs to one thread alone has none.
#[test]
fn a_byte_of_a_program_has_the_name_of_its_variable() {
    let (data, zeros) = (&raw mut MLV_NAMES_DATA as u64, &raw mut MLV_NAMES_ZEROS as u64);
    let (orders, open) = (&raw mut shop::ORDERS as u64, shop::open as *const () as u64);
    // SAFETY: nothing else uses these, which keeps them in the program.
    [data, zeros, orders].iter().for_each(|&at| unsafe { std::hint::black_box(at as *mut u64).write_volatile(1) });
    assert_eq!(std::hint::black_box(shop::open)(1), 128);
    let on_the_stack = 0u64;
    let each_threads = EACH_THREADS.with(|own| own.as_ptr() as u64);
    let (finder, model) = (ElfSymbols::of_process(std::process::id()), own_model());
    let said = |at| said(&finder, &model, at);
    assert_eq!([said(data), said(data + 31)], [0, 31].map(|by| named("MLV_NAMES_DATA", by, 32)));
    assert_eq!([said(zeros), said(zeros + 511)], [0, 511].map(|by| named("MLV_NAMES_ZEROS", by, 512)));
    let path = "mlv_trace::inspect::names::tests::shop";
    assert_eq!(said(orders + 8), named(&format!("{path}::ORDERS"), 8, 4800));
    let (function, by, size) = said(open + 1).unwrap();
    assert_eq!((function, by), (format!("{path}::open"), 1));
    assert_eq!([said(&raw const on_the_stack as u64), said(each_threads)], [None, None]);
    // Past its end there is another variable, or none.
    assert!([zeros + 512, open + size].iter().all(|&at| said(at).is_none_or(|(_, by, _)| by == 0)));
    let files: Vec<MappedFile> = model.vmas().filter_map(MappedFile::of).collect();
    for (name, at, size) in [("MLV_NAMES_ZEROS", zeros, 512), ("tests::shop::open", open, size)] {
        let found = finder.find(name, &files).found;
        assert_eq!(found.iter().map(|f| (f.addr, f.size)).collect::<Vec<_>>(), [(at, size)], "{name}");
    }
}

/// A program that says where its variables and functions are, until the end of the test.
struct Program {
    child: Child,
    /// Each with its kind, its address, its size, 0 for one that C does not tell, and
    /// its name.
    said: Vec<(String, u64, u64, String)>,
}

impl Program {
    fn start(command: &mut Command) -> Program {
        Program::watched(command, |_| ())
    }

    /// Calls `begun` with the ID of the process before it can have said anything.
    fn watched(command: &mut Command, begun: impl FnOnce(u32)) -> Program {
        let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
        begun(child.id());
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut said = Vec::new();
        for line in lines.map(Result::unwrap).take_while(|line| line != "ready") {
            let words: Vec<&str> = line.splitn(4, ' ').collect();
            if let [kind, at, size, name] = words[..] {
                let at = u64::from_str_radix(at.trim_start_matches("0x"), 16).unwrap();
                said.push((kind.to_string(), at, size.parse().unwrap(), name.to_string()));
            }
        }
        Program { child, said }
    }

    fn model(&self) -> Model {
        let MapsRead::Live(maps) = read_maps(self.child.id()).unwrap() else { panic!("it runs") };
        model(maps)
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = (self.child.kill(), self.child.wait());
    }
}

/// Programs in C and C++ and a library that is loaded twice: each says itself where its
/// variables and functions are, and what C++ calls them.
#[test]
fn a_program_and_its_libraries_have_the_names_of_their_source() {
    let (Some((program, library)), Some(cpp)) = (programs::variables(), programs::variables_cpp()) else { return };
    let mut checked = Vec::new();
    for command in [Command::new(program).arg(library), &mut Command::new(cpp)] {
        let program = Program::start(command);
        let (finder, model) = (ElfSymbols::of_process(program.child.id()), program.model());
        let files: Vec<MappedFile> = model.vmas().filter_map(MappedFile::of).collect();
        for (kind, at, size, name) in &program.said {
            let there = said(&finder, &model, *at);
            match &kind[..] {
                "variable" => {
                    assert_eq!(there, named(name, 0, *size));
                    assert_eq!(said(&finder, &model, at + size - 1), named(name, size - 1, *size));
                }
                // They do not tell the size.
                "function" | "table" => assert_eq!(there.map(|(name, by, _)| (name, by)), Some((name.clone(), 0))),
                _ => assert_eq!(there, None, "{name}"),
            }
            // Wherever `g` goes to by a name, there is what has this name.
            if kind != "nothing" {
                let search = finder.find(name, &files);
                let mut found = search.found.iter().filter(|f| f.name == *name).peekable();
                assert!(found.peek().is_some(), "{name}: {search:?}");
                // Also in the second copy of the library.
                assert!(search.found.iter().any(|f| f.name == *name && f.addr == *at), "{name} at {at:#x}: {search:?}");
                for f in found {
                    assert_eq!(said(&finder, &model, f.addr).map(|(name, by, _)| (name, by)), Some((name.clone(), 0)));
                }
            }
            checked.push(name.clone());
        }
    }
    assert_eq!(checked.iter().filter(|name| *name == "shelf").count(), 2, "{checked:?}");
    assert!(checked.iter().any(|name| name == "shop::Cache<int>::table"), "{checked:?}");
}

/// A file of its own directory, which is deleted at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("mlv-names-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The first page of `path`, mapped by the test program, as the interface asks about
/// it.
fn map(path: &Path) -> MappedFile {
    let file = File::open(path).unwrap();
    let (access, private) = (libc::PROT_READ, libc::MAP_PRIVATE);
    // SAFETY: a new mapping, which nothing reads and which stays.
    let start = unsafe {
        libc::mmap(std::ptr::null_mut(), 4096, access, private, std::os::fd::AsRawFd::as_raw_fd(&file), 0) as u64
    };
    let maps = mapped::read(std::process::id()).unwrap();
    let there = maps.iter().find(|m| m.start == start).unwrap();
    MappedFile { path: there.name().into_owned(), start, end: there.end, offset: 0, inode: there.inode }
}

/// Whether `names`, of a file that `programs::split_code` has built or one with the same
/// parts, has a function called `name`.
fn has(names: &FileNames, name: &str) -> bool {
    let file = mapped::MappedFile::of(File::open(programs::split_code().unwrap()).unwrap()).unwrap();
    let start = 0x5500_0000_0000;
    let perms = Perms::parse("r-xp").unwrap();
    let page = |at: u64| at & !(PAGE_SIZE - 1);
    let loaded = ElfHeaders::read(&file).unwrap().loads().to_vec().into_iter().map(|l| Vma {
        start: start + page(l.address),
        end: start + page(l.address + l.size + PAGE_SIZE - 1),
        offset: page(l.offset),
        ..Vma { start: 0, end: 0, perms, offset: 0, dev: (8, 1), inode: 7, name: None, kind: VmaKind::Code }
    });
    let model = model(loaded);
    let things = names.things(&names.loaded_at(&model, start).unwrap(), 0, u64::MAX, usize::MAX);
    things.largest.iter().any(|t| t.kind == SymbolKind::Function && names.name(t) == name)
}

/// A file has the names of what the program has mapped, though it was renamed or
/// deleted since, or another build has its place. Once somebody has written to it, it
/// has none, also where its time was set back; a program that maps it after that has
/// the names of the new one.
#[test]
fn names_come_only_from_the_very_file() {
    let Some(built) = programs::split_code() else { return };
    let (dir, built) = (Dir::new("very"), std::fs::read(built).unwrap());
    let mut other = built.clone();
    for at in 0..other.len() - 10 {
        if &other[at..at + 10] == b"split_work" {
            other[at..at + 10].copy_from_slice(b"other_work");
        }
    }
    let live = ElfSymbols::of_process(std::process::id());
    let served = ElfSymbols::of_served(std::process::id());
    let path = dir.write("shop.so", &built);
    let (own, seen_ns) = (map(&path), monotonic_ns());
    let has_work = |finder: &ElfSymbols, file: &MappedFile, seen_ns: u64| {
        finder.names(file, seen_ns).map(|names| has(&names.unwrap(), "split_work"))
    };
    assert_eq!([has_work(&live, &own, seen_ns), has_work(&served, &own, seen_ns)], [Ok(true), Ok(true)]);
    std::fs::rename(&path, dir.0.join("old.so")).unwrap();
    assert_eq!(has_work(&live, &own, seen_ns), Ok(true), "after it was renamed");
    // Only root opens the mapped file whatever its path leads to.
    dir.write("shop.so", &other);
    std::fs::remove_file(dir.0.join("old.so")).unwrap();
    assert_ne!(has_work(&live, &own, seen_ns), Ok(false), "after another took its place");

    let path = dir.write("bakery.so", &built);
    let (own, seen_ns) = (map(&path), monotonic_ns());
    let names = live.names(&own, seen_ns).unwrap().unwrap();
    std::fs::rename(&path, dir.0.join("baker.so")).unwrap();
    std::fs::rename(dir.0.join("baker.so"), &path).unwrap();
    assert!(!live.are_outdated(&names), "after it was renamed");
    let time = path.metadata().unwrap().modified().unwrap();
    // The clock of a file system goes in steps of some milliseconds.
    std::thread::sleep(Duration::from_millis(30));
    let mut file = File::options().write(true).open(&path).unwrap();
    file.write_all(&other).unwrap();
    assert!(live.are_outdated(&names), "after another was written into it");
    file.set_times(FileTimes::new().set_modified(time)).unwrap();
    assert_eq!(has_work(&live, &own, seen_ns), Err(CHANGED.into()), "after another was written into it");
    assert_eq!(has_work(&live, &map(&path), monotonic_ns()), Ok(false), "for who maps it now");
}

/// Of a program that ran before memlive came, nobody knows when it mapped a library: one
/// that is newer can have been written into since. The program's own file cannot. It is
/// newer where a build became the program that it had built, as `cargo run` does. What
/// memlive sees the program map is known.
#[test]
fn a_library_newer_than_the_program_has_no_names() {
    let Some((program, library)) = programs::variables() else { return };
    let dir = Dir::new("newer");
    let copies = ["program", "library.so"].map(|name| dir.0.join(name));
    let script = "sleep 0.3; cp \"$1\" \"$3\"; cp \"$2\" \"$4\"; exec \"$3\" \"$4\"";
    let mut from_the_start = None;
    let mut command = Command::new("sh");
    command.args(["-c", script, "sh", program, library]).args(&copies);
    let program = Program::watched(&mut command, |pid| from_the_start = Some(ElfSymbols::of_process(pid)));
    let (finder, model) = (ElfSymbols::of_process(program.child.id()), program.model());
    let at = |name: &str| program.said.iter().find(|said| said.3 == name).unwrap().1;
    let file = |name: &str| MappedFile::of(model.vma_at(at(name)).unwrap()).unwrap();
    let has_names =
        |finder: &ElfSymbols, name: &str| finder.names(&file(name), monotonic_ns()).map(|names| names.is_some());
    assert_eq!([has_names(&finder, "main"), has_names(&finder, "lend")], [Ok(true), Err(NEWER.into())]);
    let finder = from_the_start.unwrap();
    assert_eq!([has_names(&finder, "main"), has_names(&finder, "lend")], [Ok(true), Ok(true)]);
}

/// The file of a program can have a second name, as cargo gives it one. A new build that
/// takes the first away changes nothing in the file.
#[test]
fn a_program_keeps_its_names_as_its_file_loses_one() {
    let Some(built) = programs::variables_cpp() else { return };
    let dir = Dir::new("second");
    let (path, second) = (dir.0.join("program"), dir.0.join("program-1"));
    std::fs::copy(built, &path).unwrap();
    let program = Program::start(&mut Command::new(&path));
    let (finder, model) = (ElfSymbols::of_process(program.child.id()), program.model());
    std::thread::sleep(Duration::from_millis(30));
    std::fs::hard_link(&path, &second).unwrap();
    std::fs::remove_file(&path).unwrap();
    let (_, at, _, name) = program.said.iter().find(|said| said.0 == "variable").unwrap();
    assert_eq!(said(&finder, &model, *at).map(|(name, ..)| name).as_ref(), Some(name));
}

/// A process that another was forked to has what that had mapped, since that started.
#[test]
fn a_forked_process_started_with_the_one_before_it() {
    std::thread::sleep(Duration::from_millis(100));
    let own = started(std::process::id()).unwrap();
    // SAFETY: the child of a program with threads may only do what a signal handler
    // may, such as to wait for a signal.
    let child = match unsafe { libc::fork() } {
        0 => loop {
            // SAFETY: it has no preconditions.
            unsafe { libc::pause() };
        },
        child => child,
    };
    assert!(child > 0);
    let of_child = started(child as u32).unwrap();
    // SAFETY: the test's own child, which is waited for once.
    unsafe { (libc::kill(child, libc::SIGKILL), libc::waitpid(child, std::ptr::null_mut(), 0)) };
    let apart = of_child.0.duration_since(own.0).unwrap_or_else(|e| e.duration());
    assert!(apart < Duration::from_millis(50) && of_child.1 == own.1, "{own:?} {of_child:?}");
}

/// After the program's end, and in a recording, the file at its path counts, if it is
/// still the one from then. That of a program on another computer never does.
#[test]
fn a_file_at_a_path_counts_only_if_it_is_from_before() {
    let Some(built) = programs::split_code() else { return };
    let dir = Dir::new("path");
    let path = dir.write("shop.so", &std::fs::read(built).unwrap());
    let inode = std::os::unix::fs::MetadataExt::ino(&path.metadata().unwrap());
    let start = 0x5500_0000_0000;
    let file = MappedFile { path: path.to_str().unwrap().into(), start, end: start + 0x1000, offset: 0, inode };
    let changed = path.metadata().unwrap().modified().unwrap();
    let recorded = |after_ms: i64, clock_ns: u64| {
        let unix_ms = changed.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as i64 + after_ms;
        ElfSymbols::of_recording(unix_ms as u64, clock_ns)
    };
    let ok = |finder: ElfSymbols, seen_ns: u64| finder.names(&file, seen_ns).map(|names| names.is_some());
    let second = 1_000_000_000;
    assert_eq!(ok(recorded(2000, 5 * second), 0), Ok(true));
    assert_eq!(ok(recorded(-2000, 5 * second), 0), Err(CHANGED.into()));
    // The program mapped it after the recording had begun, or before.
    assert_eq!(ok(recorded(-2000, 5 * second), 9 * second), Ok(true));
    assert_eq!(ok(recorded(2000, 5 * second), second), Err(CHANGED.into()));
    assert_eq!(ok(ElfSymbols::new(None), 0), Err(CHANGED.into()), "nobody knows since when");
    assert_eq!(ok(ElfSymbols::of_process(std::process::id()), monotonic_ns()), Ok(true));
    assert_eq!(ok(ElfSymbols::of_served(std::process::id()), 0), Err(NOT_HERE.into()));
    let another = MappedFile { inode: inode + 1, ..file.clone() };
    let refused = ElfSymbols::of_process(std::process::id()).names(&another, 0);
    assert_eq!(refused.map(|names| names.is_some()), Err(mapped::ANOTHER_FILE.into()));
}

/// A stripped file has the names that its debug file or its small symbol table tells,
/// and says so if there is neither. What is no program has no names.
#[test]
fn a_stripped_file_says_that_it_is() {
    let (Some(whole), Some(stripped)) = (programs::split_code(), programs::split_code_stripped()) else { return };
    let (dir, whole) = (Dir::new("stripped"), std::fs::read(whole).unwrap());
    let bare = with_sections(&std::fs::read(stripped).unwrap(), &[(".gnu_debuglink", None)]);
    let mut table = Vec::new();
    std::io::Read::read_to_end(&mut xz2::read::XzEncoder::new(&whole[..], 6), &mut table).unwrap();
    let small = with_sections(&bare, &[(".gnu_debugdata", Some((0, &table)))]);
    let live = ElfSymbols::of_process(std::process::id());
    let names = |path: &Path| live.names(&map(path), monotonic_ns()).unwrap();
    let told = |path: &Path| names(path).map(|names| (names.stripped, has(&names, "split_work")));
    assert_eq!(told(Path::new(stripped)), Some((false, true)), "its debug file is beside it");
    assert_eq!(told(&dir.write("small", &small)), Some((false, true)));
    assert_eq!(told(&dir.write("bare", &bare)), Some((true, false)));
    assert_eq!(told(&dir.write("text", &[b'x'; 5000])), None);
}

/// Two programs with the same file have its names in memory once, for as long as
/// somebody uses them.
#[test]
fn names_are_shared_while_they_are_used() {
    let Some(built) = programs::split_code() else { return };
    let sessions = [(); 2].map(|()| ElfSymbols::of_process(std::process::id()));
    let dir = Dir::new("shared");
    let file = map(&dir.write("shop.so", &std::fs::read(built).unwrap()));
    let names = |session: usize| sessions[session].names(&file, monotonic_ns()).unwrap().unwrap();
    let first = names(0);
    assert!(Arc::ptr_eq(&first, &names(1)));
    let gone = Arc::downgrade(&first);
    drop(first);
    assert!(gone.upgrade().is_none());
    assert!(has(&names(1), "split_work"));
}
