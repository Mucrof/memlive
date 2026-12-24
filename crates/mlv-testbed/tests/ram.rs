//! What memlive says a program's memory in RAM consists of (`mlv_core::ram`) adds
//! up to the RSS that the kernel gives, to the page. The programs are stopped and
//! read whole: in C, C++ and Rust, with threads, with several allocators, with
//! shared memory and huge pages, and after a fork. No root needed.
//!
//! `memory-kinds` (`cpp/memory_kinds.c`) says itself where it has memory of each
//! kind, and how much of that is in RAM.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use common::Pipeline;
use mlv_core::packed::{Packed, Resident};
use mlv_core::pages::{PAGE_SIZE, USER_END};
use mlv_core::ram::{Mapper, Part, Ram};
use mlv_core::walk::{CHUNK_HEADER, WalkBound};
use mlv_core::{Body, Event, Message, Model, Source};
use mlv_proc::clock::monotonic_ns;
use mlv_proc::pagemap::{Method, PageScanner};
use mlv_proc::target::{read_smaps, read_thread_ids};
use mlv_testkit::{Need, built, built_part, skip};
use mlv_trace::agent::{Agent, AgentConfig, AgentReader};

/// Whether the parts can be compared here. Otherwise it says why not.
fn can_run() -> bool {
    if !mlv_trace::agent::built_in() {
        skip(Need::Agent, "memlive was built without the preload agent");
        return false;
    }
    let scanner = PageScanner::open(std::process::id()).expect("opening the pagemap");
    if scanner.method() == Method::Read {
        // It is in RAM, but the RSS leaves it out.
        skip(Need::Kernel, "before Linux 6.7, the kernel does not tell the page of zeros from other memory");
        return false;
    }
    true
}

/// Ends a process of the test's when it is dropped.
struct Ended(u32);

impl Drop for Ended {
    fn drop(&mut self) {
        // SAFETY: it sends a signal to a process that the test started. The
        // process is there until then, stopped or waiting for its input.
        unsafe { libc::kill(self.0 as i32, libc::SIGKILL) };
    }
}

/// A program of the testbed, whose allocations and mappings the agent reports
/// from its start.
struct Session {
    pid: u32,
    stdin: ChildStdin,
    lines: Receiver<String>,
    events: Receiver<Message>,
    p: Pipeline,
    _reader: AgentReader,
    _ended: Ended,
}

impl Session {
    fn start(program: &str, args: &[&str]) -> Session {
        let agent = Agent::create(&AgentConfig::default()).expect("creating the agent");
        agent.report_mappings();
        let mut cmd = Command::new(program);
        cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).envs(agent.env());
        let held = mlv_proc::launch::spawn_held(cmd, agent.fds()).expect("forking the program");
        let pid = held.pid();
        agent.set_target(pid);
        let (tx, events) = mlv_core::pipeline();
        let reader = agent.start(pid, tx, monotonic_ns, None).expect("starting the agent reader");
        let mut child = held.release().expect("starting the program");
        let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        let (line_tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            BufReader::new(stdout).lines().map_while(Result::ok).for_each(|line| drop(line_tx.send(line)));
            let _ = child.wait();
        });
        Session { pid, stdin, lines, events, p: Pipeline::new(), _reader: reader, _ended: Ended(pid) }
    }

    /// Follows the program until it prints `ready`. Returns the lines before.
    fn until(&mut self, ready: &str) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut said = Vec::new();
        loop {
            while let Ok(line) = self.lines.try_recv() {
                if line == ready {
                    self.p.feed(vec![common::snapshot(self.pid)], false);
                    self.p.settle_agent(&self.events, Duration::from_millis(300));
                    return said;
                }
                said.push(line);
            }
            assert!(Instant::now() < deadline, "the program never said {ready:?}, but {said:?}");
            self.p.pump(&self.events, Duration::from_millis(20));
            self.p.feed(vec![common::snapshot(self.pid)], false);
        }
    }
}

/// Stops all threads of `pid`: its memory then stays as it is.
fn stop(pid: u32) {
    // SAFETY: it sends a signal to a process that the test started.
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGSTOP) }, 0);
    let runs = |tid: &u32| {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")).unwrap();
        !stat.rsplit(')').next().unwrap().trim_start().starts_with('T')
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    while read_thread_ids(pid).unwrap().iter().any(runs) {
        assert!(Instant::now() < deadline, "the program does not stop");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The RSS of `pid` that the kernel gives.
fn kernels_figure(pid: u32) -> u64 {
    let rollup = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).unwrap();
    let rss = rollup.lines().find_map(|line| line.strip_prefix("Rss:")?.trim().strip_suffix("kB")).expect("an RSS");
    rss.trim().parse::<u64>().unwrap() * 1024
}

/// Tells each of `to` what the stopped program `pid` has mapped, all of its pages,
/// and what the kernel says of each mapping. Returns the RSS that the kernel gives.
fn read_whole(pid: u32, to: &mut [&mut Pipeline]) -> u64 {
    let mut scanner = PageScanner::open(pid).expect("opening the pagemap");
    let snapshot = common::snapshot(pid);
    let Body::VmaSync(maps) = &snapshot.body else { unreachable!("a snapshot of the mappings") };
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let rss = kernels_figure(pid);
        let usage = Body::Usage(read_smaps(pid).unwrap());
        let mut read = vec![snapshot.clone(), Event::new(monotonic_ns(), Source::ProcPoll, usage)];
        for v in maps.vmas.iter().filter(|v| v.end <= USER_END) {
            let mut runs = Vec::new();
            assert_eq!(scanner.scan(v.start, v.end, 0, &mut runs).expect("reading pages"), v.end);
            let pages = Body::PageRuns { start: v.start, end: v.end, runs };
            read.push(Event::new(monotonic_ns(), Source::PageScan, pages));
        }
        // The kernel can take pages from a stopped program when it needs memory.
        if kernels_figure(pid) == rss {
            to.iter_mut().for_each(|p| p.feed(read.clone(), true));
            return rss;
        }
        assert!(Instant::now() < deadline, "the RSS of a stopped program keeps changing");
    }
}

/// What the memory of `model` in RAM consists of, which adds up to `rss`.
fn adding_up_to(rss: u64, model: &Model, program: &str) -> Ram {
    let ram = Ram::of(model, false);
    assert_eq!(ram.total(), rss, "{program}: the parts, and the kernel's figure");
    assert_eq!(ram.unread, 0, "{program} was read whole");
    let kept: u64 = ram.kept_by.iter().map(|&(_, bytes)| bytes).sum();
    assert_eq!(kept + ram.kept_by_other + ram.free_pages, ram.bytes(Part::Free), "{program}: who keeps free memory");
    cells_add_up_to(rss, model, program);
    ram
}

/// The cells of the view that shows only the memory in RAM hold all of it, `rss` bytes,
/// whatever each stands for, and so do its groups.
fn cells_add_up_to(rss: u64, model: &Model, program: &str) {
    let memory = Resident::of(model);
    assert_eq!((memory.total(), memory.left_out().unread), (rss, 0), "{program}: what is in RAM");
    for (bytes_per_cell, apart) in [(4096, true), (32 << 10, true), (32 << 10, false), (4 << 20, false)] {
        let packed = Packed::new(&memory, bytes_per_cell, 28, apart);
        let cells = (0..packed.total_lines())
            .flat_map(|line| packed.pieces(line))
            .flat_map(|piece| (0..piece.cells).map(move |i| piece.start + i * bytes_per_cell));
        let in_ram = |cell: u64| model.residency().resident_bytes(cell, cell + bytes_per_cell);
        assert_eq!(cells.map(in_ram).sum::<u64>(), rss, "{program}: cells of {bytes_per_cell} bytes");
        let groups: u64 = packed.groups().iter().map(|group| group.bytes).sum();
        assert_eq!(groups, rss, "{program}: the groups");
    }
}

/// A program, what it is told first, and what it says once it waits.
type Program = (Option<&'static str>, &'static [&'static str], &'static str, &'static str);

/// Whether the program is traced from its start or was not traced at all, and
/// whether it is seen live or in a recording: the parts add up, and nothing is
/// said to be in use or free without a trace.
#[test]
fn the_parts_add_up_to_the_kernels_figure() {
    if !can_run() {
        return;
    }
    // glibc takes memory for the last one in pieces, among mappings of the
    // program's.
    let programs: [Program; 6] = [
        (built_part!("MLV_HEAP_WORKERS"), &[], "go", "quiet 1"),
        (built_part!("MLV_HEAP_WORKERS_JEMALLOC"), &[], "go", "quiet 1"),
        (built_part!("MLV_HEAP_WORKERS_MIMALLOC"), &[], "go", "quiet 1"),
        (built_part!("MLV_ON_MIMALLOC"), &["/dev/null"], "", "ready"),
        (built_part!("MLV_HEAP_CASES"), &["threads"], "", "ready"),
        (built_part!("MLV_HEAP_CASES"), &["scattered", "sbrk", "mapped"], "", "ready"),
    ];
    for (program, args, told, ready) in programs {
        let Some(program) = program else { continue };
        let mut s = Session::start(program, args);
        s.p.record("ram");
        if !told.is_empty() {
            writeln!(s.stdin, "{told}").unwrap();
        }
        s.until(ready);
        stop(s.pid);
        let mut untraced = Pipeline::new();
        let rss = read_whole(s.pid, &mut [&mut s.p, &mut untraced]);
        let ram = adding_up_to(rss, &s.p.model, program);
        assert!(ram.bytes(Part::Blocks) > 0 && ram.bytes(Part::Memlive) > 0, "{program}: {ram:?}");
        if s.p.model.heap().in_glibc_chunks() {
            assert_eq!(ram.bytes(Part::Unknown), 0, "{program}: every block is known");
        }
        let known = adding_up_to(rss, &untraced.model, program);
        assert_eq!([Part::Blocks, Part::Free].map(|part| known.bytes(part)), [0, 0], "{program} was not traced");
        for part in [Part::Program, Part::Shared, Part::Memlive] {
            assert_eq!(known.bytes(part), ram.bytes(part), "{program}: {part:?} without a trace");
        }

        let (replayed, keyframes) = s.p.replayed();
        assert!(keyframes > 0);
        assert_eq!(Ram::of(&replayed, false), ram, "{program}: replayed");
    }
}

/// Each piece of `memory-kinds` is in the part it belongs to, with what is in RAM
/// of it, and in no other. So it is in a child of the program, which has a copy
/// of its memory.
#[test]
fn every_kind_of_memory_is_in_its_part() {
    if !can_run() {
        return;
    }
    let Some(program) = built!("MLV_MEMORY_KINDS") else { return };
    let mut s = Session::start(program, &[]);
    let said = s.until("ready");
    let child: u32 = said.last().unwrap().strip_prefix("child ").unwrap().parse().unwrap();
    let _ended = Ended(child);
    let now = monotonic_ns();
    let copy = Pipeline::from_model(s.p.model.inherit(child, s.pid, now));

    for (pid, p, who) in [(s.pid, &mut s.p, "the program"), (child, &mut { copy }, "its child")] {
        stop(pid);
        let rss = read_whole(pid, &mut [&mut *p]);
        let ram = adding_up_to(rss, &p.model, who);
        assert_eq!(ram.bytes(Part::Unknown), 0, "{who}: every block is known");
        let mut in_kind = BTreeMap::<&str, u64>::new();
        for piece in said.iter().filter(|line| !line.starts_with("child")) {
            let words: Vec<&str> = piece.split(' ').collect();
            let address = |word: &str| u64::from_str_radix(word.trim_start_matches("0x"), 16).unwrap();
            let (kind, start, end, in_ram) =
                (words[0], address(words[1]), address(words[2]), words[3].parse().unwrap());
            let part = match kind {
                "mapped" | "offered" | "zeros" => Part::Mapped,
                "shared" => Part::Shared,
                "program" => Part::Program,
                "block" => Part::Blocks,
                "stack" => Part::Stacks,
                other => panic!("{other:?} is of no known kind"),
            };
            let bytes = ram.bytes_in(&p.model, part, start, end);
            // The kernel can have taken what was offered. A child gets the
            // pages of files, and of shared memory, only when it uses them.
            match kind {
                "offered" => assert!(bytes <= in_ram, "{who}: {piece}"),
                "shared" if who == "its child" => assert_eq!(bytes, 0, "{who}: {piece}"),
                _ => assert_eq!(bytes, in_ram, "{who}: {piece}"),
            }
            for other in Part::ALL.into_iter().filter(|&other| other != part) {
                assert_eq!(ram.bytes_in(&p.model, other, start, end), 0, "{who}: {other:?} in {piece}");
            }
            *in_kind.entry(kind).or_default() += in_ram;
        }
        assert_eq!(in_kind.len(), 7, "{said:?}");

        // Whose calls mapped it.
        let mut mapped = BTreeMap::<String, u64>::new();
        for (by, bytes) in &ram.mapped {
            let who = match by {
                Mapper::Code(stack) => p.model.call_site(*stack).map_or("?", |site| site.function).to_string(),
                Mapper::File(_) => "a file".into(),
                other => format!("{other:?}"),
            };
            *mapped.entry(who).or_default() += bytes;
        }
        assert_eq!(mapped["main"], 8 << 20, "{who}: {mapped:?}");
        assert_eq!(mapped["a file"], 512 << 10, "{who}: {mapped:?}");
        let by_function = in_kind["mapped"] - mapped["main"] - mapped["a file"];
        assert!((by_function..=by_function + (512 << 10)).contains(&mapped["map_memory"]), "{who}: {mapped:?}");
        // Seven of eight rows were freed, and each page still has one.
        assert!(ram.bytes(Part::Free) - ram.free_pages > 7 * 400 * 500, "{who}: {ram:?}");
    }
}

/// The free memory in RAM is what malloc's records list as free, page by page. So
/// it is for a program that memlive attached to while it ran: it then knows no
/// more than what a walk of these records found.
#[test]
fn the_free_memory_in_ram_is_what_mallocs_records_list() {
    if !can_run() {
        return;
    }
    let Some(program) = built!("MLV_HEAP_WORKERS") else { return };
    let mut s = Session::start(program, &[]);
    writeln!(s.stdin, "go").unwrap();
    s.until("quiet 1");
    let mut late = Pipeline::new();
    late.feed(vec![common::snapshot(s.pid)], true);
    let (ts, walk) = mlv_proc::heapwalk::walk_process(s.pid, WalkBound::Whole, monotonic_ns).expect("walking the heap");
    assert!(walk.skipped.is_empty(), "parts not walked: {:?}", walk.skipped);
    let walk = Arc::new(walk);
    late.feed(vec![Event::new(ts, Source::Walker, Body::HeapWalk(walk.clone()))], true);
    stop(s.pid);
    let rss = read_whole(s.pid, &mut [&mut s.p, &mut late]);

    let pages = s.p.model.residency();
    let in_ram = |addr: u64, size: u64| {
        let (mut at, end, mut sum) = (addr + CHUNK_HEADER, addr + CHUNK_HEADER + size, 0);
        while at < end {
            let next = end.min((at / PAGE_SIZE + 1) * PAGE_SIZE);
            let page = at - at % PAGE_SIZE;
            sum += if pages.resident_bytes(page, page + PAGE_SIZE) > 0 { next - at } else { 0 };
            at = next;
        }
        sum
    };
    let free: u64 = walk.chunks.iter().filter(|c| c.state.is_free()).map(|c| in_ram(c.addr, c.size)).sum();
    assert!(free > 1 << 20, "malloc's records only list {free} free bytes");
    for (model, how) in [(&s.p.model, "traced"), (&late.model, "from the walk")] {
        let ram = adding_up_to(rss, model, program);
        assert_eq!(ram.bytes(Part::Unknown), 0, "{how}: every block is known");
        // Besides, the records tell of the threads' caches, and of 16 bytes that a
        // block before a free chunk can have to spare. Less than a chunk is not
        // counted at the end of a page.
        let counted = ram.bytes(Part::Free);
        assert!(counted.abs_diff(free) * 100 < free, "{how}: {counted} free bytes, and malloc's records list {free}");
    }
}
