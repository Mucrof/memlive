//! The search in a child that has memory of every kind at a known place, and
//! in core files made here.

use mlv_core::search::Hit;
use mlv_testkit::corefile::{self, HEAP, STACK, kernel};

use super::*;

const PAGE: u64 = PAGE_SIZE;

/// Where the child's memory is.
const BASE: u64 = 0x10_0000_0000;
/// The mapping right after the first one.
const NEXT: u64 = BASE + 16 * PAGE;
const UNTOUCHED: u64 = BASE + (1 << 30);
const UNTOUCHED_LEN: u64 = 64 << 20;
const FILE: u64 = BASE + (2 << 30);
const SHARED: u64 = BASE + (3 << 30);
const SOME_LEN: u64 = 1 << 20;
const END: u64 = SHARED + SOME_LEN;

const TEXT: &[u8] = b"user=demo;token=1234";
const NUMBER: u64 = 0x1122_3344_5566_7788;

/// Makes the memory of the child, in the child: only system calls, as after the
/// fork of a process with threads. False if one fails.
///
/// # Safety
///
/// Only in a process that has nothing else at [`BASE`] and after.
unsafe fn make_memory() -> bool {
    use libc::{MAP_ANONYMOUS, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_SHARED, PROT_NONE, PROT_READ, PROT_WRITE};
    const GUARD_INSTALL: i32 = 102;
    // SAFETY: as the caller says; everything written lies in what is mapped
    // here.
    unsafe {
        let map = |at: u64, len: u64, flags: i32, fd: i32| {
            let prot = if fd < 0 { PROT_READ | PROT_WRITE } else { PROT_READ };
            libc::mmap(at as *mut _, len as usize, prot, flags | MAP_FIXED_NOREPLACE, fd, 0) == at as *mut _
        };
        let put = |at: u64, bytes: &[u8]| std::ptr::copy_nonoverlapping(bytes.as_ptr(), at as *mut u8, bytes.len());
        let program = libc::open(c"/proc/self/exe".as_ptr(), libc::O_RDONLY);
        let mapped = map(BASE, 17 * PAGE, MAP_PRIVATE | MAP_ANONYMOUS, -1)
            && map(UNTOUCHED, UNTOUCHED_LEN, MAP_PRIVATE | MAP_ANONYMOUS, -1)
            && map(FILE, SOME_LEN, MAP_PRIVATE, program)
            && map(SHARED, SOME_LEN, MAP_SHARED | MAP_ANONYMOUS, -1);
        if !mapped {
            return false;
        }
        put(BASE + 0x10, TEXT);
        // Across two pages.
        put(BASE + 2 * PAGE - 7, TEXT);
        // Page 3 is never touched, page 4 only read.
        std::ptr::read_volatile((BASE + 4 * PAGE) as *const u8);
        // On the two sides of a page that cannot be read (or that was never
        // touched, before Linux 6.13).
        put(BASE + 6 * PAGE - 4, &TEXT[..4]);
        put(BASE + 7 * PAGE, &TEXT[4..]);
        libc::madvise((BASE + 6 * PAGE) as *mut _, PAGE as usize, GUARD_INSTALL);
        // In a page without access.
        put(BASE + 8 * PAGE, TEXT);
        put(BASE + 10 * PAGE + 8, &NUMBER.to_le_bytes());
        put(BASE + 10 * PAGE + 20, &(NUMBER as u32).to_le_bytes());
        // Across two mappings.
        put(NEXT - 10, TEXT);
        libc::mprotect((BASE + 8 * PAGE) as *mut _, PAGE as usize, PROT_NONE) == 0
            && libc::mprotect(NEXT as *mut _, PAGE as usize, PROT_READ) == 0
    }
}

/// A child that has that memory and waits, killed when dropped.
struct Child(u32);

impl Child {
    fn new() -> Child {
        let mut ready = [0i32; 2];
        // SAFETY: a valid out-pointer. The child makes system calls alone, and
        // has nothing at `BASE`, where no program of this machine is loaded.
        let pid = unsafe {
            assert_eq!(libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC), 0);
            let pid = libc::fork();
            if pid == 0 {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                let made = [make_memory() as u8];
                libc::write(ready[1], made.as_ptr().cast(), 1);
                loop {
                    libc::pause();
                }
            }
            pid
        };
        assert!(pid > 0, "{}", std::io::Error::last_os_error());
        let child = Child(pid as u32);
        let mut made = [0u8];
        // SAFETY: the pipe made above, whose ends are closed once each.
        unsafe {
            libc::close(ready[1]);
            assert_eq!(libc::read(ready[0], made.as_mut_ptr().cast(), 1), 1);
            libc::close(ready[0]);
        }
        assert_eq!(made, [1], "the child could not map its memory");
        // Its first call of `pause` brings the code of that into RAM.
        let sleeps = || std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap().contains(") S ");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !sleeps() {
            assert!(Instant::now() < deadline, "the child did not go to sleep");
            std::thread::sleep(Duration::from_millis(1));
        }
        child
    }

    fn live(&self, method: Method) -> (Live, Vec<Vma>) {
        let Ok(MapsRead::Live(maps)) = target::read_maps(self.0) else { panic!("the child is gone") };
        let mut pages = PageScanner::open(self.0).unwrap();
        pages.set_method(method);
        (Live { memory: ProcessMemory::new(self.0), pages, runs: Vec::new(), patience: Duration::ZERO }, maps)
    }

    /// The pages in RAM of `[start, end)`.
    fn in_ram(&self, start: u64, end: u64) -> u64 {
        let mut runs = Vec::new();
        PageScanner::open(self.0).unwrap().scan(start, end, 0, &mut runs).unwrap();
        runs.iter().filter(|r| r.flags.has(PageFlags::PRESENT)).map(|r| (r.end - r.start) / PAGE).sum()
    }

    /// The memory the child has in RAM, and its page tables, in KiB.
    fn uses(&self) -> Vec<String> {
        let read = |file: &str| std::fs::read_to_string(format!("/proc/{}/{file}", self.0)).unwrap();
        let of = |text: String, names: &[&str]| -> Vec<String> {
            text.lines().filter(|l| names.iter().any(|n| l.starts_with(n))).map(String::from).collect()
        };
        [of(read("smaps_rollup"), &["Rss:", "Swap:"]), of(read("status"), &["VmPTE:"])].concat()
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        // SAFETY: plain system calls on the test's own child.
        unsafe {
            libc::kill(self.0 as libc::pid_t, libc::SIGKILL);
            libc::waitpid(self.0 as libc::pid_t, std::ptr::null_mut(), 0);
        }
    }
}

fn pattern(typed: &str) -> Pattern {
    Pattern::parse(typed).unwrap().unwrap()
}

/// Every step of a search, put together: the hits from `from` up to `to`, and
/// the bytes read and left out of all the memory.
fn all(search: &dyn ContentSearcher, what: &Pattern, from: u64, to: u64) -> (Vec<Hit>, u64, LeftOut) {
    let (mut at, mut hits, mut read, mut left_out) = (from, Vec::new(), 0, LeftOut::default());
    loop {
        let step = search.look(what, at, 1000).unwrap();
        hits.extend(step.hits);
        read += step.read;
        left_out += step.left_out;
        match step.next {
            Some(next) => at = next,
            None => break,
        }
    }
    hits.retain(|h| h.at < to);
    (hits, read, left_out)
}

/// The text is found in every page that holds it, across two pages and across
/// two mappings. What lies on the two sides of a page that cannot be read is no
/// hit, nor is what the program itself cannot read. So too where the page map is
/// read page by page.
#[test]
fn what_a_program_has_in_ram_is_found() {
    let child = Child::new();
    let text = pattern("\"user=demo;token=1234\"");
    let at = [BASE + 0x10, BASE + 2 * PAGE - 7, NEXT - 10];
    let hits = at.map(|at| Hit { at, len: TEXT.len() as u32 });
    let (found, _, left_out) = all(&ProcessContents::new(child.0), &text, BASE, END);
    assert_eq!((&found[..], left_out.swapped), (&hits[..], 0), "a guard page is not swapped out");
    for method in [Method::Scan, Method::Read] {
        let (mut live, maps) = child.live(method);
        let found = step(&mut live, searched(&maps), &text, BASE, 1000, || false).unwrap();
        assert_eq!((&found.hits[..3], found.left_out.swapped), (&hits[..], 0), "{method:?}");
    }
    let number = pattern(&format!("={NUMBER:#x}"));
    let (hits, ..) = all(&ProcessContents::new(child.0), &number, BASE, END);
    assert_eq!(hits, [Hit { at: BASE + 10 * PAGE + 8, len: 8 }]);
    let low = pattern(&format!("={}", NUMBER as u32));
    let (hits, ..) = all(&ProcessContents::new(child.0), &low, BASE, END);
    assert_eq!(hits.iter().map(|h| h.at - BASE - 10 * PAGE).collect::<Vec<_>>(), [8, 20], "as a word of 4 bytes");
}

/// A page that the kernel is moving is back after a moment. One that is swapped out
/// is not, and is not waited for much longer.
#[test]
fn what_seems_to_be_swapped_out_is_looked_at_again() {
    let look = |back_at: u32, mut patience: Duration| {
        let (had, mut looks) = (patience, 0);
        let swapped = settled(&mut patience, || {
            looks += 1;
            (looks < back_at, looks < back_at)
        });
        (looks, swapped, had - patience)
    };
    let all = Duration::from_millis(200);
    assert_eq!(look(1, all), (1, false, Duration::ZERO));
    assert_eq!(look(4, all), (4, false, 7 * FIRST_NAP));
    let (looks, swapped, waited) = look(u32::MAX, all);
    assert!(swapped && looks < 15 && waited < 2 * LAST_NAP, "{looks} looks, {waited:?}");
    assert_eq!(look(4, Duration::ZERO), (1, true, Duration::ZERO));
}

/// A search through all of a program's memory maps none of it: what the
/// program has in RAM stays as it was, its page tables too, and what it never
/// touched stays untouched.
#[test]
fn a_search_leaves_a_program_s_memory_as_it_was() {
    let child = Child::new();
    let untouched = [(UNTOUCHED, UNTOUCHED_LEN), (FILE, SOME_LEN), (SHARED, SOME_LEN), (BASE + 3 * PAGE, PAGE)];
    let before = child.uses();
    assert_eq!(before.len(), 3, "{before:?}");
    let (hits, read, _) = all(&ProcessContents::new(child.0), &pattern("\"user=demo"), 0, u64::MAX);
    assert!(hits.len() >= 3 && read >= 8 * PAGE, "{hits:x?}, {read} bytes");
    assert_eq!(child.uses(), before);
    for (start, len) in untouched {
        assert_eq!(child.in_ram(start, start + len), 0, "{start:#x}");
    }
}

/// Once the program has ended, nothing is read by its pid.
#[test]
fn a_program_that_ended_is_not_read() {
    let child = Child::new();
    let pin = Arc::new(Pin::new(child.0).unwrap());
    let search = ProcessContents::new(child.0).with_pin(Some(pin));
    let text = pattern("\"user=demo");
    assert!(!search.look(&text, BASE, 10).unwrap().hits.is_empty());
    let pid = child.0;
    // SAFETY: plain signal delivery to the test's own child.
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    // Its memory goes a moment before its end is told.
    let deadline = Instant::now() + Duration::from_secs(10);
    while search.look(&text, BASE, 10) != Err("the program has ended".into()) {
        assert!(Instant::now() < deadline, "{:x?}", search.look(&text, BASE, 10));
    }
    // Without a pin: the zombie has no memory.
    assert_eq!(ProcessContents::new(pid).look(&text, BASE, 10), Err("the process has exited".into()));
}

#[test]
fn memlive_does_not_search_itself() {
    let said = ProcessContents::new(std::process::id()).look(&pattern("\"user=demo"), 0, 10);
    assert!(said.as_ref().is_err_and(|e| e.contains("its own memory")), "{said:?}");
}

/// A core file made for a test, removed when dropped.
struct Temp(std::path::PathBuf);

impl Temp {
    fn new(name: &str, bytes: &[u8]) -> Temp {
        let path = std::env::temp_dir().join(format!("mlv-search-{name}-{}", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        Temp(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A core file is searched where it holds the program's memory, and says how
/// much of what the program could read it does not hold.
#[test]
fn a_core_file_is_searched_where_it_holds_memory() {
    let mut image = kernel(b"/no/such/prog");
    let mut unknown = 0;
    for l in &mut image.loads {
        if l.start == HEAP {
            corefile::put(&mut l.bytes, PAGE as usize - 3, TEXT);
        }
        if l.start == STACK {
            corefile::put(&mut l.bytes, 64, TEXT);
        }
    }
    let file = Temp::new("held", &image.bytes());
    let core = crate::corefile::CoreFile::open(&file.0).unwrap();
    for m in core.mappings.iter().filter(|m| m.vma.perms.read) {
        if !m.vma.name.as_deref().is_some_and(|n| n.starts_with("[v")) {
            unknown += m.vma.len() - m.held;
        }
    }
    assert!(unknown > 0, "code that the program never changed is left out of it");
    let (hits, read, left_out) = all(&core.contents(), &pattern("\"user=demo;token=1234"), 0, u64::MAX);
    assert_eq!(hits.iter().map(|h| h.at).collect::<Vec<_>>(), [HEAP + PAGE - 3, STACK + 64]);
    assert_eq!(left_out, LeftOut { unknown, ..LeftOut::default() });
    let held: u64 = core.mappings.iter().filter(|m| m.vma.perms.read).map(|m| m.held).sum();
    assert!(read > 0 && read <= held, "{read} of {held}");
    // From an address in the middle of it on.
    assert_eq!(all(&core.contents(), &pattern("\"user="), HEAP + PAGE, u64::MAX).0.len(), 1);
}

/// A file that claims more memory than could be read, with nothing there, is
/// searched at once.
#[test]
fn a_core_file_of_holes_is_searched_at_once() {
    let mut bytes = kernel(b"/no/such/prog").bytes();
    let header = (64..).step_by(56).find(|&at| bytes[at + 16..at + 24] == STACK.to_le_bytes()).unwrap();
    corefile::put(&mut bytes, header + 32, &(1u64 << 45).to_le_bytes());
    corefile::put(&mut bytes, header + 40, &(1u64 << 45).to_le_bytes());
    let file = Temp::new("holes", &bytes);
    std::fs::File::options().write(true).open(&file.0).unwrap().set_len(1 << 43).unwrap();
    let core = crate::corefile::CoreFile::open(&file.0).unwrap();
    let began = Instant::now();
    let (_, read, _) = all(&core.contents(), &pattern("\"user=demo"), 0, u64::MAX);
    assert!(read < 1 << 20, "{read} bytes");
    assert!(began.elapsed() < Duration::from_secs(1), "{:?}", began.elapsed());
}
