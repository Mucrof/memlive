//! Tests of the core file reader on files made here: as the kernel and gdb
//! write them, cut short, damaged, and made to mislead. `mlv-testbed` opens
//! real ones.

use std::io::Write as _;
use std::path::PathBuf;

use mlv_testkit::corefile::*;
use proptest::prelude::*;

use super::*;

/// A file made for a test, removed when dropped.
struct Temp(PathBuf);

impl Temp {
    fn new(bytes: &[u8]) -> Temp {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let name = format!("mlv-core-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().join(name);
        std::fs::File::create(&path).unwrap().write_all(bytes).unwrap();
        Temp(path)
    }

    fn open(&self) -> CoreFile {
        CoreFile::open(&self.0).unwrap()
    }

    fn refusal(&self) -> String {
        format!("{:#}", CoreFile::open(&self.0).err().expect("refused"))
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// What the file itself lacks: the program it is of has no file here in most
/// tests, which it says too.
fn lacks(core: &CoreFile) -> Vec<&str> {
    core.missing
        .iter()
        .map(String::as_str)
        .filter(|text| !text.starts_with("memlive does not have the code of prog"))
        .collect()
}

fn line(m: &CoreMapping) -> String {
    format!("{:x}-{:x} {} {}", m.vma.start, m.vma.end, m.access, m.vma.name.as_deref().unwrap_or("-"))
}

/// A file as the kernel writes it: every mapping with its permissions and the
/// names `/proc` gives it, the threads, the one that crashed first, the signal
/// with its address. What the file does not hold cannot be read.
#[test]
fn a_kernels_core_file_is_read_as_it_is() {
    let core = Temp::new(&kernel(b"/no/such/prog").bytes()).open();
    assert_eq!(core.writer, Writer::Kernel);
    assert_eq!((core.pid, &*core.name, core.arguments.as_deref()), (11, "prog", Some("prog --crash")));
    assert_eq!(core.program.as_deref(), Some("/no/such/prog"));
    let missing =
        "memlive does not have the code of prog: there is no file at its path. To look for it in DIR, use --files DIR";
    assert_eq!(core.missing, [missing]);
    let lines: Vec<String> = core.mappings.iter().map(line).collect();
    assert_eq!(
        lines,
        [
            "555500000000-555500001000 r-- /no/such/prog",
            "555500001000-555500002000 r-x /no/such/prog",
            "555500002000-555500003000 r-- /no/such/prog",
            "555500003000-555500004000 rw- /no/such/prog",
            "555510000000-555510002000 rw- -",
            "7f0000000000-7f0000001000 --- -",
            "7f0000001000-7f0000003000 rw- -",
            "7f1000001000-7f1000003000 r-- [vvar]",
            "7f1000003000-7f1000004000 r-- [vvar_vclock]",
            "7f1000004000-7f1000005000 r-x [vdso]",
            "7ffc00000000-7ffc00002000 rw- [stack]",
        ]
    );
    let tids: Vec<u32> = core.threads.iter().map(|t| t.tid).collect();
    assert_eq!(tids, [12, 11]);
    let t = &core.threads[0];
    assert_eq!((t.ip, t.sp(), t.tp), (PROGRAM + PAGE + 8, THREADS + 2 * PAGE, THREADS + 2 * PAGE + 0x100));
    #[cfg(target_arch = "x86_64")]
    assert_eq!((t.regs[0], t.regs[8], t.regs[15]), (0x100 + 10, 0x100 + 9, 0x100), "rax, r8 and r15");
    let signal = core.signal.as_ref().unwrap();
    assert_eq!((signal.name().as_str(), signal.address()), ("SIGSEGV (11)", Some(0x10)));

    let mem = core.memory();
    let mut b = [0u8; 8];
    for (at, byte) in [(DATA, 0xdd), (HEAP + 0x1ff8, 0x11), (STACK, 0x44), (VDSO, 0x33)] {
        assert_eq!(mem.read(at, &mut b), Ok(8), "{at:#x}");
        assert_eq!(b, [byte; 8], "{at:#x}");
    }
    // Code the program never changed, whose file is not there; memory without
    // access; the kernel's own, which it cannot write; nothing at all.
    for at in [PROGRAM + PAGE, THREADS, VDSO - PAGE, HEAP + 2 * PAGE, 0, u64::MAX - 8] {
        assert!(mem.read(at, &mut b).is_err(), "{at:#x} read as {b:x?}");
    }
    let mut whole = vec![0u8; 4 * PAGE as usize];
    assert_eq!(mem.read(HEAP + PAGE, &mut whole), Ok(PAGE as usize), "up to the mapping's end");
    assert_eq!(core.mapping(PROGRAM + PAGE).unwrap().missing, Some(Missing::LeftOut));
    assert_eq!(core.files[0].on_disk, OnDisk::Gone);
}

/// Bytes the core file leaves out come from the program's file only while that
/// is the very one: with its build ID and its program headers. A file rebuilt
/// since gives nothing, though its path is the same.
#[test]
fn a_mapped_file_is_read_only_if_it_is_the_very_one() {
    let code = |file: &[u8]| {
        let on_disk = Temp::new(file);
        let core = Temp::new(&kernel(on_disk.0.to_str().unwrap().as_bytes()).bytes()).open();
        let mut b = [0u8; 4];
        let read = core.memory().read(PROGRAM + PAGE, &mut b).map(|_| b);
        let mut relocated = [0u8; 4];
        core.memory().read(PROGRAM + 2 * PAGE, &mut relocated).unwrap();
        assert_eq!(relocated, [0xee; 4], "what the program changed is the core file's");
        (core.files[0].on_disk.clone(), read.ok())
    };
    assert_eq!(code(&program(1, 0xc3)), (OnDisk::Same, Some([0xc3; 4])));
    assert_eq!(code(&program(2, 0xc3)), (OnDisk::Another, None), "another build ID");
    let mut moved = program(1, 0xc3);
    put(&mut moved, 64 + 2 * 56 + 8, &(2 * PAGE).to_le_bytes());
    assert_eq!(code(&moved), (OnDisk::Another, None), "its code at another place");
    assert_eq!(code(b"not a program"), (OnDisk::Another, None));
}

/// A program that Go's linker made is known by the build ID in Go's own note,
/// the only one that its program headers lead to. A note without contents, as
/// `-buildid=` leaves it, tells nothing.
#[test]
fn a_go_program_is_known_by_gos_build_id() {
    let gos = |id: &[u8]| {
        let mut file = program(1, 0xc3);
        let mut note: Vec<u8> = [4u32, id.len() as u32, 4].iter().flat_map(|v| v.to_le_bytes()).collect();
        note.extend(b"Go\0\0");
        note.extend(id);
        note.resize(note.len().next_multiple_of(4), 0);
        let len = note.len() as u64;
        // GNU's follows it, behind what the program header covers.
        note.extend(&file[0x200..0x200 + 36]);
        put(&mut file, 0x200, &note);
        put(&mut file, 64, &program_header(4, R, 0x200, 0x200, len, len));
        file
    };
    let opened = |had: &[u8], here: &[u8]| {
        let on_disk = Temp::new(here);
        let mut image = kernel(on_disk.0.to_str().unwrap().as_bytes());
        image.loads[0].bytes = had[..PAGE as usize].to_vec();
        Temp::new(&image.bytes()).open().files[0].on_disk.clone()
    };
    let (one, other) = (gos(&[b'a'; 83]), gos(&[b'b'; 83]));
    assert_eq!(opened(&one, &one), OnDisk::Same);
    assert_eq!(opened(&one, &other), OnDisk::Another);
    let none = gos(b"");
    assert_eq!(opened(&none, &none), OnDisk::NoBuildId);
}

/// The very file is found in a directory named for it, right there or under the
/// path the program had it at, and beside the core file, by the name a library
/// is linked under too. One of its name that is another is passed over, and
/// told where none is the right one.
#[test]
fn a_mapped_file_is_looked_for_in_other_directories() {
    let root = std::env::temp_dir().join(format!("mlv-core-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let file = |path: &str, bytes: &[u8]| {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
    };
    let (right, wrong) = (program(1, 0xc3), program(2, 0xcc));
    file("cores/core", &kernel(b"/gone/lib/libdemo.so.1.2 (deleted)").bytes());
    let open = |named: &[&str]| {
        let named: Vec<PathBuf> = named.iter().map(|dir| root.join(dir)).collect();
        let core = CoreFile::open_with(&root.join("cores/core"), &named).unwrap();
        let mut b = [0u8; 1];
        let code = core.memory().read(PROGRAM + PAGE, &mut b).map(|_| b[0]).ok();
        let info = &core.files[0];
        let place = info.elsewhere.as_ref().map(|p| p.strip_prefix(&root).unwrap().to_str().unwrap().to_string());
        assert_eq!(core.file(1).is_ok(), code.is_some());
        assert_eq!(core.missing.is_empty(), code.is_some(), "{:?}", core.missing);
        (info.on_disk.clone(), place, code, info.why_not())
    };
    let found = |place: &str| (OnDisk::Same, Some(place.to_string()), Some(0xc3), None);

    assert_eq!(open(&[]), (OnDisk::Gone, None, None, Some("there is no file at its path".into())));
    file("cores/libdemo.so.1.2", &wrong);
    let why =
        format!("there is no file at its path, and {} is a different one", root.join("cores/libdemo.so.1.2").display());
    assert_eq!(open(&["none"]), (OnDisk::Gone, Some("cores/libdemo.so.1.2".into()), None, Some(why)));
    // Beside the core file, under the name programs ask for.
    file("cores/libdemo.so.1", &right);
    assert_eq!(open(&[]), found("cores/libdemo.so.1"));
    // A directory that is named goes first, and the next one after one with
    // another file.
    file("flat/libdemo.so.1.2", &right);
    file("old/libdemo.so.1.2", &wrong);
    assert_eq!(open(&["old", "none", "flat"]), found("flat/libdemo.so.1.2"));
    // A copy of the program's file system, whose links lead to places in it.
    file("root/usr/lib/libdemo.so.1.2", &right);
    std::os::unix::fs::symlink("/usr", root.join("root/gone")).unwrap();
    assert_eq!(open(&["root", "flat"]), found("root/gone/lib/libdemo.so.1.2"));
    std::fs::remove_dir_all(&root).unwrap();
}

/// A core file often lies beside its program, which may have been built again since.
/// The path and the directory lead to the same file then, which is told once.
#[test]
fn a_rebuilt_program_beside_the_core_file_is_told_once() {
    let rebuilt = Temp::new(&program(2, 0xcc));
    let core = Temp::new(&kernel(rebuilt.0.to_str().unwrap().as_bytes()).bytes()).open();
    assert_eq!(core.files[0].why_not().as_deref(), Some("the file at its path is a different one"));
}

/// A file of debug information split off a program is not taken for it, though
/// some tools leave the program headers in it as they were: its code is not
/// there.
#[test]
fn debug_information_alone_is_not_the_program() {
    let with_section = |kind: u32| {
        let mut file = program(1, 0xc3);
        let at = file.len();
        let mut code = [0u8; 64];
        put(&mut code, 4, &kind.to_le_bytes());
        put(&mut code, 8, &6u64.to_le_bytes());
        file.extend([0; 64]);
        file.extend(code);
        put(&mut file, 40, &(at as u64).to_le_bytes());
        put(&mut file, 58, &[64, 0, 2, 0]);
        let on_disk = Temp::new(&file);
        Temp::new(&kernel(on_disk.0.to_str().unwrap().as_bytes()).bytes()).open().files[0].on_disk.clone()
    };
    assert_eq!((with_section(1), with_section(8)), (OnDisk::Same, OnDisk::Another));
}

/// A file of data is told from a program by what the core file has of them, the
/// first page of every program and none of data. The very file can be had open;
/// why another cannot is said.
#[test]
fn data_files_are_told_from_programs() {
    const DATA_FILE: u64 = 0x6000_0000_0000;
    let on_disk = Temp::new(&program(1, 0xc3));
    let path = on_disk.0.to_str().unwrap().as_bytes();
    let mut image = kernel(path);
    image.load(DATA_FILE, 2, R, Vec::new());
    let at = |n: u64| PROGRAM + n * PAGE;
    let mut files: Vec<_> = (0..4u64).map(|i| (at(i), at(i + 1), i * PAGE, path)).collect();
    files.push((DATA_FILE, DATA_FILE + 2 * PAGE, 0, b"/usr/share/demo/data"));
    image.notes.iter_mut().find(|n| n.1 == 0x4649_4c45).unwrap().2 = mapped(4096, &files);
    let core = Temp::new(&image.bytes()).open();
    let of = |addr: u64| core.mapping(addr).unwrap().vma.inode;
    assert_eq!(core.file_info(of(PROGRAM)).unwrap().on_disk, OnDisk::Same);
    assert_eq!(core.file_info(of(DATA_FILE)).unwrap().on_disk, OnDisk::Data);
    assert_eq!(core.file(of(PROGRAM)).unwrap().read().unwrap(), program(1, 0xc3));
    assert!(
        core.file(of(DATA_FILE)).unwrap_err().to_string().contains("cannot check whether this is the right data file")
    );
    assert!(core.file(of(HEAP)).is_err() && core.file(99).is_err(), "no file of that number");
    // What is known, in as few stretches as there are.
    let known = [(PROGRAM, PROGRAM + 4 * PAGE), (HEAP, HEAP + 2 * PAGE)];
    assert_eq!(core.known()[..2], known);
    // With no program's first page kept, any file may be one.
    for l in &mut image.loads {
        l.bytes.clear();
    }
    let core = Temp::new(&image.bytes()).open();
    assert!(core.files.iter().all(|f| f.on_disk == OnDisk::NoBuildId), "{:?}", core.files);
}

/// Where the writer was told to leave private memory out, the pages of files
/// the program changed are left out with it, and cannot be told from those it
/// did not change: none is read from the files.
#[test]
fn files_are_not_read_for_memory_the_program_may_have_changed() {
    let on_disk = Temp::new(&program(1, 0xc3));
    let mut image = kernel(on_disk.0.to_str().unwrap().as_bytes());
    for l in image.loads.iter_mut().skip(1) {
        l.bytes.clear();
    }
    let core = Temp::new(&image.bytes()).open();
    assert_eq!(core.files[0].on_disk, OnDisk::Same);
    assert!(core.memory().read(PROGRAM + PAGE, &mut [0u8; 4]).is_err());
}

#[test]
fn what_gdb_does_not_tell_is_not_known() {
    let core = Temp::new(&gdb(b"/no/such/prog").bytes()).open();
    assert_eq!(core.writer, Writer::Gdb);
    let lines: Vec<String> = core.mappings.iter().map(line).collect();
    assert_eq!(
        lines,
        [
            "555500000000-555500001000 r-- /no/such/prog",
            "555500001000-555500002000 r-x /no/such/prog",
            "555500002000-555500003000 r-- /no/such/prog",
            "555500003000-555500004000 rw- /no/such/prog",
            "555510000000-555510002000 rw- -",
            "7f0000000000-7f0000001000 ?-- -",
            "7f0000001000-7f0000003000 rw- -",
            "7f1000004000-7f1000005000 ?-x [vdso]",
            "7ffc00000000-7ffc00002000 rw- [stack]",
        ]
    );
    let m = core.mapping(PROGRAM + PAGE).unwrap();
    assert!(m.access.as_loaded && m.missing == Some(Missing::LeftOut));
    assert!(!core.mapping(DATA).unwrap().access.as_loaded);
    assert_eq!(core.mapping(THREADS).unwrap().vma.kind, mlv_core::VmaKind::Guard);
}

/// A thread's control block is never zeros: where it is, gdb could not read the
/// mapping from there on, which is said and not read as zeros. The rest of the
/// mapping is as it was.
#[test]
fn stacks_gdb_could_not_read_are_missing_not_zeros() {
    let mut image = gdb(b"/no/such/prog");
    let pages = 3 * GDB_PIECE / PAGE;
    let stacks = image.loads.iter_mut().find(|l| l.start == THREADS + PAGE).unwrap();
    stacks.len = pages * PAGE;
    stacks.bytes = vec![0x22; GDB_PIECE as usize];
    stacks.bytes.resize(stacks.len as usize, 0);
    let tp = THREADS + PAGE + 2 * GDB_PIECE + 0x100;
    let mut with = |tp: u64| {
        image.notes.retain(|n| n.1 != 1 && n.1 != 0x401);
        thread(&mut image, 11, 0, PROGRAM, STACK + 0x1000, HEAP);
        thread(&mut image, 12, 0, PROGRAM, tp - 0x100, tp);
        Temp::new(&image.bytes()).open()
    };
    let core = with(tp);
    let m = core.mapping(tp).unwrap();
    assert_eq!((m.missing, m.held), (Some(Missing::Lost), GDB_PIECE));
    let mut b = [0u8; 4];
    assert_eq!(core.memory().read(THREADS + PAGE, &mut b), Ok(4));
    assert!(core.memory().read(THREADS + PAGE + GDB_PIECE, &mut b).is_err());
    assert_eq!(
        lacks(&core),
        ["gdb could not read 2 MiB of the program and wrote zeros instead, also for the stack of one thread"]
    );
    assert_eq!(core.signal, None, "a program that gdb only looked at got no signal");
    // With its control block there, the zeros are zeros.
    let core = with(THREADS + PAGE + 0x100);
    assert_eq!((lacks(&core).len(), core.mapping(tp).unwrap().missing), (0, None));
}

/// A file cut short opens with what it has, and says what is missing; memory
/// past its end is not known.
#[test]
fn a_core_file_cut_short_opens_with_what_it_has() {
    let whole = kernel(b"/no/such/prog").bytes();
    let core = Temp::new(&whole[..whole.len() - 3 * PAGE as usize]).open();
    assert_eq!(core.threads.len(), 2);
    let stack = core.mapping(STACK).unwrap();
    assert_eq!((stack.missing, stack.held), (Some(Missing::CutOff), 0));
    assert!(core.memory().read(STACK, &mut [0u8; 8]).is_err());
    let [lack] = lacks(&core)[..] else { panic!("{:?}", core.missing) };
    assert!(lack.contains("cut short") && lack.contains("missing"), "{lack}");
    // Wherever it ends, it opens or is refused in words.
    for end in (0..whole.len()).step_by(97) {
        let file = Temp::new(&whole[..end]);
        match CoreFile::open(&file.0) {
            Ok(core) => assert!(!lacks(&core).is_empty(), "cut at {end}"),
            Err(e) => assert!(end < 64 + 56, "cut at {end}: {e:#}"),
        }
    }
}

/// What is no core file memlive reads is refused, saying what it is, and a
/// packed one with the command that unpacks it.
#[test]
fn other_files_are_refused_by_name() {
    let mut image = kernel(b"/no/such/prog").bytes();
    let mut with = |at: usize, bytes: &[u8]| {
        let old = image[at..at + bytes.len()].to_vec();
        put(&mut image, at, bytes);
        let why = Temp::new(&image).refusal();
        put(&mut image, at, &old);
        why
    };
    let other = if elf::MACHINE == 62 { (183u16, "64-bit ARM (aarch64)") } else { (62, "x86-64") };
    assert!(with(18, &other.0.to_le_bytes()).contains(other.1));
    assert!(with(18, &243u16.to_le_bytes()).contains("RISC-V"));
    assert!(with(4, &[1]).contains("32-bit program"));
    assert!(with(5, &[2]).contains("big-endian"));
    assert!(with(16, &3u16.to_le_bytes()).contains("a program or a library, not a core file"));
    assert!(with(0, b"#!/bin/sh").contains("it is not a core file"));
    assert!(Temp::new(b"").refusal().contains("empty"));
    for (magic, command) in [
        (&b"\x28\xb5\x2f\xfd"[..], "zstd -d"),
        (b"\x04\x22\x4d\x18", "lz4 -d"),
        (b"\xfd7zXZ\0", "xz -dc"),
        (b"\x1f\x8b\x08", "gzip -dc"),
        (b"BZh9", "bzip2 -dc"),
        (b"ProblemType: Crash\n", "apport-unpack"),
    ] {
        let file = Temp::new(magic);
        let why = file.refusal();
        assert!(why.contains(command) && why.contains(file.0.to_str().unwrap()), "{why}");
    }
    assert!(format!("{:#}", CoreFile::open(Path::new("/")).err().unwrap()).contains("not a regular file"));
    assert!(CoreFile::open(Path::new("/no/such/core")).is_err());
    assert_eq!(quoted(Path::new("a file's")), r"'a file'\''s'");
    assert_eq!(quoted(Path::new("-rf")), "'./-rf'");
}

/// A FIFO is refused at once, not opened, which would wait for its writer.
#[test]
fn a_fifo_is_refused_without_waiting() {
    let path = Temp::new(b"");
    std::fs::remove_file(&path.0).unwrap();
    let c = std::ffi::CString::new(path.0.to_str().unwrap()).unwrap();
    // SAFETY: a valid path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert!(path.refusal().contains("not a regular file"));
}

/// Mappings that cannot be (off the pages, past the end of the address space,
/// on top of each other, or naming bytes another has) are left out and counted,
/// so that a small file cannot claim any amount of memory with contents.
#[test]
fn mappings_that_cannot_be_are_left_out() {
    let mut bytes = kernel(b"/no/such/prog").bytes();
    let sane = Temp::new(&bytes).open().mappings.len();
    // The sixth program header, the heap's: its fields in turn.
    let heap = 64 + 56 * 5;
    for (field, value) in [
        (16, HEAP + 8),
        (40, u64::MAX - 4095),
        (40, 1 << 60),
        (40, 3),
        (32, u64::MAX),
        (8, u64::MAX - 100),
        (16, DATA),
        (8, 2 * PAGE),
    ] {
        let mut bad = bytes.clone();
        put(&mut bad, heap + field, &value.to_le_bytes());
        let core = Temp::new(&bad).open();
        assert!(core.mappings.len() >= sane - 1, "{field} {value:#x}");
        let [lack] = lacks(&core)[..] else { panic!("{field} {value:#x}: {:?}", core.missing) };
        assert!(lack.contains("damaged"), "{lack}");
        assert!(core.mappings.windows(2).all(|w| w[0].vma.end <= w[1].vma.start));
    }
    // More program headers than the file can hold: those it has are read.
    put(&mut bytes, 56, &0xfffeu16.to_le_bytes());
    let core = Temp::new(&bytes).open();
    assert!(core.mappings.len() >= sane && !lacks(&core).is_empty());
}

/// Notes that claim more than the file holds are not believed: neither their
/// sizes, nor the number of mapped files, nor a list that runs past its end.
#[test]
fn notes_that_claim_too_much_are_not_believed() {
    let image = kernel(b"/no/such/prog");
    let with = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut image = image.clone();
        change(&mut image.notes.iter_mut().find(|n| n.1 == 0x4649_4c45).unwrap().2);
        Temp::new(&image.bytes()).open()
    };
    for count in [u64::MAX, u64::MAX / 24, 1 << 40] {
        let core = with(&|b| put(b, 0, &count.to_le_bytes()));
        assert_eq!((core.files.len(), core.threads.len()), (0, 2));
    }
    // Offsets whose place in bytes is past any file's end.
    let core = with(&|b| put(b, 8, &(1u64 << 60).to_le_bytes()));
    assert!(core.files.len() <= 1, "{:?}", core.files);
    // Two files on top of each other: the first is kept.
    let core = with(&|b| put(b, 16 + 24, &PROGRAM.to_le_bytes()));
    assert!(core.mappings.windows(2).all(|w| w[0].vma.end <= w[1].vma.start));
    // A note longer than the notes, and notes of zeros.
    let mut bytes = image.bytes();
    let notes = 64 + 56 * (image.loads.len() + 1);
    put(&mut bytes, notes + 4, &u32::MAX.to_le_bytes());
    let core = Temp::new(&bytes).open();
    assert_eq!((core.threads.len(), core.missing.len()), (0, 1), "{:?}", core.missing);
    let len = image.note_bytes().len();
    bytes[notes..notes + len].fill(0);
    let core = Temp::new(&bytes).open();
    assert!(core.missing[0].contains("no notes"), "{:?}", core.missing);
}

/// A file of a few KiB on the disk that claims terabytes, with its headers and
/// notes in holes, is opened at once with no more memory than its claims can
/// make it read.
#[test]
fn a_file_of_holes_is_opened_at_once() {
    let mut bytes = elf_header(0xffff);
    // The number of program headers in the first section header, the sections
    // and the notes far out in the hole.
    put(&mut bytes, 40, &4096u64.to_le_bytes());
    bytes.extend(program_header(4, 0, 1 << 30, 0, 1 << 40, 0));
    bytes.extend(program_header(1, R | W, 1 << 41, 0x1000_0000, 1 << 40, 1 << 40));
    bytes.resize(8192, 0);
    put(&mut bytes, 4096 + 44, &u32::MAX.to_le_bytes());
    let file = Temp::new(&bytes);
    std::fs::OpenOptions::new().write(true).open(&file.0).unwrap().set_len(1 << 42).unwrap();
    let t0 = Instant::now();
    let core = file.open();
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    assert_eq!(core.mappings.len(), 1);
    assert_eq!(core.memory().written(0x1000_0000, 0x1000_0000 + (1 << 40)), Some(Vec::new()));
    assert_eq!(core.memory().first_touched(0x1000_0000, 0x1000_0000 + (1 << 40)), Some(None));
    assert!(core.missing.iter().any(|m| m.contains("notes")), "{:?}", core.missing);
}

/// A scan for pointers reads what the file has data for, not what it claims: a
/// writable mapping of 64 TiB of which it holds a page, or only a hole, takes no
/// longer than the page.
#[test]
fn a_pointer_scan_reads_only_what_the_file_has() {
    let mut image = kernel(b"/no/such/prog");
    let target = HEAP + 0x40;
    let stacks = image.loads.iter_mut().find(|l| l.start == THREADS + PAGE).unwrap();
    put(&mut stacks.bytes, 0x1100, &target.to_le_bytes());
    let heap = image.loads.iter_mut().find(|l| l.start == HEAP).unwrap();
    put(&mut heap.bytes, 0x88, &target.to_le_bytes());
    let below = PROGRAM - (64 << 40);
    image.loads.insert(0, Load { start: below, len: 32 << 40, flags: R | W, bytes: target.to_le_bytes().to_vec() });
    image.loads[0].bytes.resize(PAGE as usize, 0);
    let file = Temp::new(&image.bytes());
    // Another 32 TiB, all of it a hole at the end of the file.
    let size = std::fs::metadata(&file.0).unwrap().len().next_multiple_of(PAGE);
    let mut bytes = std::fs::read(&file.0).unwrap();
    let hole = program_header(1, R | W, size, below + (32 << 40), 1 << 40, 32 << 40);
    put(&mut bytes, 64 + 56 * 2, &hole);
    std::fs::write(&file.0, &bytes).unwrap();
    std::fs::OpenOptions::new().write(true).open(&file.0).unwrap().set_len(size + (1 << 40)).unwrap();
    let t0 = Instant::now();
    let scanner = file.open().pointers();
    let hits = scanner.who_points(target, target + 1, 100).unwrap().hits;
    let at: Vec<_> = hits.into_iter().map(|h| h.holder).collect();
    use mlv_core::pointers::Holder::Memory;
    assert_eq!(at, [Memory(below), Memory(HEAP + 0x88), Memory(THREADS + PAGE + 0x1100)]);
    // Of two blocks, the one those words point at is reached.
    let blocks = [(HEAP + 0x40, HEAP + 0x80), (HEAP + 0x100, HEAP + 0x140)];
    let found = scanner.reachability(&blocks.to_vec().into(), None).unwrap();
    assert_eq!(found.unreachable, [blocks[1]]);
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
}

/// The text in a block that leaked is the file's.
#[test]
fn a_block_that_leaked_has_its_text() {
    let mut image = kernel(b"/no/such/prog");
    let heap = image.loads.iter_mut().find(|l| l.start == HEAP).unwrap();
    put(&mut heap.bytes, 0x108, b"customer-12\0");
    let blocks = [(HEAP + 0x40, HEAP + 0x80), (HEAP + 0x100, HEAP + 0x140)];
    let found = Temp::new(&image.bytes()).open().pointers().reachability(&blocks.to_vec().into(), None).unwrap();
    let texts: Vec<_> = found.texts.iter().map(|text| text.as_ref().map(|t| (t.at, &*t.text))).collect();
    assert_eq!((found.unreachable, texts), (blocks.to_vec(), vec![None, Some((8, "customer-12"))]));
}

/// Which pages can hold anything but zeros is told by the holes in the file,
/// as a live program's page tables tell it, in whole pages.
#[test]
fn holes_in_the_file_are_memory_never_written() {
    let mut image = Image::default();
    let start = 0x1000_0000;
    image.load(start, 64, R | W, vec![0; 64 * PAGE as usize]);
    let bytes = image.bytes();
    let at = bytes.len() as u64 - 64 * PAGE;
    let file = Temp::new(&bytes[..at as usize]);
    {
        use std::os::unix::fs::FileExt as _;
        let f = std::fs::OpenOptions::new().write(true).open(&file.0).unwrap();
        f.set_len(bytes.len() as u64).unwrap();
        f.write_at(&[7], at + 16 * PAGE + 9).unwrap();
        f.sync_all().unwrap();
    }
    let mem = file.open().memory();
    let written = mem.written(start, start + 64 * PAGE).unwrap();
    // A file system keeps data in blocks of its own size, so more than the one
    // page may count as written, but none far from it.
    let (first, last) = (written[0].0, written.last().unwrap().1);
    assert!(first <= start + 16 * PAGE && last > start + 16 * PAGE, "{written:x?}");
    let (first, can) = mem.first_touched(start, start + 64 * PAGE).unwrap().unwrap();
    assert!(can && first <= start + 16 * PAGE);
    let mut b = [1u8; 16];
    assert_eq!(mem.read(start, &mut b), Ok(16));
    assert_eq!(b, [0; 16]);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 300, ..ProptestConfig::default() })]

    /// A file damaged anywhere opens or is refused, without a panic, and what it
    /// gives holds together: mappings apart and in order, no more bytes known
    /// than each has, and reads that end where they must.
    #[test]
    fn damaged_files_never_mislead(
        changes in prop::collection::vec((0usize..3000, any::<u8>()), 1..12),
        cut in prop::option::of(0usize..60_000),
        by_gdb in any::<bool>(),
    ) {
        let image = if by_gdb { gdb(b"/no/such/prog") } else { kernel(b"/no/such/prog") };
        let mut bytes = image.bytes();
        for (at, byte) in changes {
            let n = bytes.len();
            bytes[at % n] = byte;
        }
        if let Some(cut) = cut {
            bytes.truncate(cut);
        }
        let file = Temp::new(&bytes);
        let Ok(core) = CoreFile::open(&file.0) else { return Ok(()) };
        prop_assert!(core.mappings.windows(2).all(|w| w[0].vma.end <= w[1].vma.start));
        let mem = core.memory();
        let mut b = vec![0u8; 8192];
        for m in &core.mappings {
            let len = m.vma.end - m.vma.start;
            prop_assert!(m.vma.start < m.vma.end && m.held + m.from_file <= len);
            if let Ok(n) = mem.read(m.vma.start, &mut b) {
                prop_assert!(n <= b.len());
            }
            let _ = mem.written(m.vma.start, m.vma.end);
        }
        if let Ok(glibc) = &core.glibc {
            let _ = heapwalk::walk_for_good(&mem, &core.vmas(), &core.threads, glibc, 1 << 16);
        }
        let _ = core.pointers().who_points(HEAP, HEAP + PAGE, 100);
    }
}
