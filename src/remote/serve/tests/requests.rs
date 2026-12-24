//! Tests of what a viewer is served: the stream, and an answer to each of
//! its requests.

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use mlv_core::contents::CaptureRequest;
use mlv_core::focus::Focus;
use mlv_core::ripples::Ripples;
use mlv_core::search::Pattern;
use mlv_core::{Body, Message, Model};
use mlv_format::wire::{self, Reply, Request, ToServer, ToViewer};
use mlv_proc::{ProcessMemory, target};

use super::*;
use crate::monotonic_ns;
use crate::remote::serve::process::{Asking, ENDED, Handles, MARK_LABEL_MAX, Stream};
use crate::remote::serve::viewer::SCANS_WAITING;

/// `serve` against a child of the test (which may read its memory
/// without root), with a viewer's end made by hand: the greeting, the
/// stream, a read of memory, and the end when the viewer goes away.
/// A second viewer that connects meanwhile starts from the model serve
/// kept, and the first going away does not end serve while it stays.
#[test]
fn viewers_are_served_the_stream_and_their_requests() {
    let program = Program::sleep();
    let pid = program.pid();
    let socket = std::env::temp_dir().join(format!("memlive-test-{}.sock", std::process::id()));
    let args = ["memlive", "serve", "-p", &pid.to_string(), "--socket", socket.to_str().unwrap(), "--via", "poll"];
    let (ServeTarget::Pid(pid), opts, poll, _) = serve_args(&args) else { panic!("a pid") };
    let target = crate::collectors::summary(&mlv_proc::target::inspect(pid).unwrap(), false);
    let server = std::thread::spawn(move || serve(Served::Running(pid, target), &poll, opts));
    let stream = connect(&socket);
    let mut reader = stream.try_clone().unwrap();
    let (hello, processes) = greeting(&mut reader);
    assert_eq!((hello.version, hello.follows, processes.len()), (wire::VERSION, false, 1));
    assert_eq!((processes[0].pid, processes[0].memory), (pid, true));
    // The facts of the collector's machine, for the viewer's recording.
    assert_eq!((processes[0].arch.as_str(), processes[0].page_size), (std::env::consts::ARCH, 4096));
    assert!(processes[0].model.is_empty(), "nothing collected before the first viewer");
    // The stream: the first snapshot of the mappings, among others.
    let stack = stack_of(&mut reader);
    let writer = Mutex::new(stream.try_clone().unwrap());
    let ask = |request| wire::write_frame(&mut *lock(&writer), &ToServer::For { pid, request }).is_ok();
    assert!(ask(Request::Read { id: 9, addr: stack, len: 64 }));
    let reply = wait_for(&mut reader, |frame| match frame {
        ToViewer::Reply { id, reply } => Some((id, reply)),
        _ => None,
    });
    assert!(matches!(reply, (9, Reply::Memory(Ok(ref bytes))) if bytes.len() == 64), "{reply:?}");
    // Without root this collector may not stop the program: a copy of
    // memory contents is refused, and the refusal says so.
    assert!(!processes[0].capture);
    let req = CaptureRequest { start: stack, end: stack + 4096, label: "mark 1".into() };
    assert!(ask(Request::Capture(req)));
    let refused = wait_for(&mut reader, |frame| match frame {
        ToViewer::Warning { text, .. } if text.starts_with(mlv_core::contents::NOT_KEPT) => Some(text),
        _ => None,
    });
    assert!(refused.contains("mark 1") && refused.contains("cannot stop"), "{refused}");
    // A second viewer starts from what serve kept: the mappings.
    let second = connect(&socket);
    let mut second_reader = second.try_clone().unwrap();
    let (_, processes) = greeting(&mut second_reader);
    let model = wire::decode_model(&processes[0].model).unwrap();
    assert!(model.vmas().any(|v| v.name.as_deref() == Some("[stack]")), "the second viewer starts from the model");
    // The first goes; serve goes on answering the second, then ends
    // with it.
    drop((stream, reader, writer));
    let read = ToServer::For { pid, request: Request::Read { id: 1, addr: stack, len: 16 } };
    assert!(wire::write_frame(&mut second.try_clone().unwrap(), &read).is_ok());
    let reply = wait_for(&mut second_reader, |frame| match frame {
        ToViewer::Reply { id, reply } => Some((id, reply)),
        _ => None,
    });
    assert!(matches!(reply, (1, Reply::Memory(Ok(ref bytes))) if bytes.len() == 16), "{reply:?}");
    drop((second, second_reader));
    server.join().unwrap().unwrap();
}

/// `serve -- PROGRAM`: the program starts once a viewer connects, traced
/// from its first instruction without root; serve may stop it, so it keeps
/// memory contents when asked; and it is stopped when the viewer goes away.
#[test]
fn a_program_serve_starts_waits_for_the_viewer_and_ends_with_it() {
    let socket = std::env::temp_dir().join(format!("memlive-test-{}-started.sock", std::process::id()));
    let args = ["memlive", "serve", "--socket", socket.to_str().unwrap(), "--", "sleep", "1000"];
    let (ServeTarget::Program(command), opts, poll, launch) = serve_args(&args) else { panic!("a program") };
    assert_eq!(command, ["sleep", "1000"]);
    let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, opts));
    let stream = connect(&socket);
    let mut reader = stream.try_clone().unwrap();
    let (_, processes) = greeting(&mut reader);
    let p = &processes[0];
    assert!(p.launched && p.capture && p.walker, "{p:?}");
    assert_eq!(p.name, "sleep");
    let pid = p.pid;
    // Traced from its start, and its stack is there to copy.
    let (mut from_start, mut stack) = (false, None);
    while !from_start || stack.is_none() {
        if let ToViewer::Events { events, .. } = frame(&mut reader) {
            for e in &events {
                match &e.body {
                    Body::HeapTraced { from_start: true } => from_start = true,
                    Body::Map { vma: v, .. } if v.name.as_deref() == Some("[stack]") => stack = Some(v.end - 4096),
                    _ => {}
                }
            }
        }
    }
    let at = stack.unwrap();
    let req = CaptureRequest { start: at, end: at + 4096, label: "mark 1".into() };
    let capture = ToServer::For { pid, request: Request::Capture(req) };
    assert!(wire::write_frame(&mut stream.try_clone().unwrap(), &capture).is_ok());
    let capture = wait_for(&mut reader, |frame| match frame {
        ToViewer::Events { events, .. } => events.into_iter().find_map(|e| match e.body {
            Body::Contents(c) => Some(c),
            _ => None,
        }),
        _ => None,
    });
    assert_eq!((&*capture.label, capture.copied()), ("mark 1", 4096), "with their bytes");
    // The viewer goes away: the program is stopped with the collectors.
    drop((stream, reader));
    server.join().unwrap().unwrap();
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists(), "the program was stopped");
}

/// A viewer's copy of memory is bounded as its mark is: its label, which
/// goes into the stream with the copy and its mark, to every viewer and
/// recording, has at most [`MARK_LABEL_MAX`] bytes, and its range is not
/// empty. One that is not is refused, with why, to that viewer alone, and
/// nothing of it enters the stream; a copy asked for after it is made, and
/// both viewers get it.
#[test]
fn a_viewers_copy_is_bounded_as_its_mark_and_refused_to_it_alone() {
    let socket = std::env::temp_dir().join(format!("memlive-test-{}-copies.sock", std::process::id()));
    let args = ["memlive", "serve", "--socket", socket.to_str().unwrap(), "--", "sleep", "1000"];
    let (ServeTarget::Program(command), opts, poll, launch) = serve_args(&args) else { panic!("a program") };
    let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, opts));
    let first = connect(&socket);
    let mut first_reader = first.try_clone().unwrap();
    let (_, processes) = greeting(&mut first_reader);
    let pid = processes[0].pid;
    let stack = stack_of(&mut first_reader);
    let second = connect(&socket);
    let mut second_reader = second.try_clone().unwrap();
    greeting(&mut second_reader);
    let long: Arc<str> = "x".repeat(MARK_LABEL_MAX + 1).into();
    let copy = |start, end, label: &Arc<str>| {
        let request = Request::Capture(CaptureRequest { start, end, label: label.clone() });
        assert!(wire::write_frame(&mut first.try_clone().unwrap(), &ToServer::For { pid, request }).is_ok());
    };
    copy(stack, stack + 4096, &long);
    copy(stack, stack, &"empty".into());
    copy(stack, stack + 4096, &"after".into());
    // What a viewer gets of the copies, until the one made: the
    // refusals.
    let refusals = |reader: &mut UnixStream| {
        let mut refused = Vec::new();
        loop {
            match frame(reader) {
                ToViewer::Warning { pid: from, text }
                    if from == pid && text.starts_with(mlv_core::contents::NOT_KEPT) =>
                {
                    refused.push(text)
                }
                ToViewer::Events { events, .. } => {
                    for e in &events {
                        let label = match &e.body {
                            Body::Mark { label } => label,
                            Body::Contents(c) => &c.label,
                            _ => continue,
                        };
                        assert!(label.len() <= MARK_LABEL_MAX, "the long label entered the stream");
                        if matches!(e.body, Body::Contents(_)) && &**label == "after" {
                            return refused;
                        }
                    }
                }
                _ => {}
            }
        }
    };
    let refused = refusals(&mut first_reader);
    assert_eq!(refused.len(), 2, "{refused:?}");
    let label =
        format!("memlive serve refused a label of {} bytes (the maximum is {MARK_LABEL_MAX})", MARK_LABEL_MAX + 1);
    assert_eq!(refused[0], format!("{}: {label}", mlv_core::contents::NOT_KEPT));
    assert!(refused[1].starts_with(mlv_core::contents::NOT_KEPT) && refused[1].contains("serve refused the range"));
    assert_eq!(refusals(&mut second_reader), Vec::<String>::new(), "the other viewer was told of them");
    drop((first, first_reader, second, second_reader));
    server.join().unwrap().unwrap();
}

/// A copy refused because the one before is still being made, or because
/// the collectors cannot stop the program, is said to the viewer that asked
/// alone. Put into the stream, the refusal would be counted by every
/// viewer's interface against the marks it waited for.
#[test]
fn a_copy_refused_is_said_to_its_viewer_alone() {
    let live = Program::sleep();
    let pid = live.pid();
    let (marks, stream) = mpsc::sync_channel(16);
    // A copier that takes nothing: always still copying.
    let (capturer, _copies) = mpsc::sync_channel::<CaptureRequest>(0);
    let p = Arc::new(Process {
        pid,
        pin: Arc::new(target::Pin::new(pid).unwrap()),
        target: crate::collectors::summary(&target::inspect(pid).unwrap(), false),
        from_fork: false,
        can: (false, false, true),
        memory: ProcessMemory::new(pid),
        handles: Mutex::new(Some(Handles {
            focus: Arc::new(Focus::default()),
            marks,
            walker: None,
            capturer: Some(capturer),
            pointers: None,
        })),
        stream: Mutex::default(),
        collectors: Mutex::new(None),
        ended: AtomicBool::new(false),
        exited: AtomicBool::new(false),
        foreign: AtomicBool::new(false),
        asked: Mutex::new(Vec::new()),
        forwarder: Mutex::new(None),
    });
    let (viewer, mut theirs) = viewer_pair();
    theirs.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    p.handle(&viewer, Request::Capture(CaptureRequest { start: 0x1000, end: 0x2000, label: "busy".into() }));
    match wire::read_frame::<ToViewer>(&mut theirs) {
        Ok(ToViewer::Warning { pid: from, text }) => {
            assert_eq!(from, pid);
            assert_eq!(
                text,
                format!("{} at busy: memlive serve is still copying the last contents", mlv_core::contents::NOT_KEPT)
            );
        }
        other => panic!("the viewer that asked was not told: {other:?}"),
    }
    assert!(stream.try_recv().is_err(), "the refusal went into the stream, to every viewer");
}

/// A copy refused before its label is looked at says the label back cut to
/// [`MARK_LABEL_MAX`] bytes, at a character's boundary, even one of 64 MiB.
#[test]
fn a_refused_copy_says_its_label_back_cut() {
    let (viewer, mut theirs) = viewer_pair();
    // The second cut inside a character, which starts at an odd byte.
    for label in ["x".repeat(1 << 20), format!("x{}", "é".repeat(MARK_LABEL_MAX))] {
        let req = mlv_core::contents::CaptureRequest { start: 0x1000, end: 0x2000, label: label.as_str().into() };
        refuse(&viewer, 7, Request::Capture(req), "why");
        let ToViewer::Warning { pid: 7, text } = wire::read_frame::<ToViewer>(&mut theirs).unwrap() else {
            panic!("not a warning about the process")
        };
        let cut = text.strip_prefix(&format!("{} at ", mlv_core::contents::NOT_KEPT)).unwrap();
        let cut = cut.strip_suffix("…: why").expect("the label cut, and why");
        assert!(cut.len() <= MARK_LABEL_MAX && label.starts_with(cut), "{} bytes", cut.len());
        assert!(cut.len() > MARK_LABEL_MAX - 4, "{} bytes", cut.len());
    }
}

/// A viewer's marks are marks only: an allocation sent as one is
/// refused with a warning and never enters the stream, and a mark is
/// stamped by serve when it arrives. A viewer's pointer scans are made
/// one after the other in one thread of its own: a hundred `Reach`
/// requests are all answered, by one thread.
#[test]
fn a_viewer_sends_only_marks_and_its_scans_take_one_thread() {
    let _alone = lock(&SCANS);
    let (_program, pid, socket, server) = serve_sleep("requests");
    let stream = connect(&socket);
    let mut reader = stream.try_clone().unwrap();
    greeting(&mut reader);
    let writer = Mutex::new(stream.try_clone().unwrap());
    let ask = |request| wire::write_frame(&mut *lock(&writer), &ToServer::For { pid, request }).is_ok();
    let forged = mlv_core::Event {
        ts_ns: 1,
        tid: 4242,
        src: mlv_core::Source::Agent,
        body: Body::Alloc { addr: 0xdead_0000, size: 77, stack: 0 },
    };
    assert!(ask(Request::Mark(forged)));
    let asked = monotonic_ns();
    let mark =
        || Request::Mark(mlv_core::Event::new(1, mlv_core::Source::Agent, Body::Mark { label: "mark 1".into() }));
    assert!(ask(mark()));
    // Serve answers a mark it cannot take while the collectors catch up
    // (their channel is full): the test asks again, as the user would.
    let (mut refused, mut marked, mut busy) = (None, None, 0);
    while refused.is_none() || marked.is_none() {
        match frame(&mut reader) {
            ToViewer::Warning { text, .. } if text.contains("not one") => {
                assert!(text.starts_with(mlv_core::MARK_NOT_SET), "{text}");
                refused = Some(text);
            }
            ToViewer::Warning { text, .. } if text.starts_with(mlv_core::MARK_NOT_SET) => {
                assert!(text.contains("busy"), "{text}");
                busy += 1;
                assert!(busy < 1000, "serve stays too busy for a mark");
                std::thread::sleep(Duration::from_millis(10));
                assert!(ask(mark()));
            }
            ToViewer::Events { events, .. } => {
                for e in events {
                    match &e.body {
                        Body::Alloc { addr: 0xdead_0000, .. } => panic!("the forged allocation entered the stream"),
                        Body::Mark { label } if &**label == "mark 1" => marked = Some(e),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if busy > 0 {
        eprintln!("serve was busy: the mark was asked for {} times", busy + 1);
    }
    let marked = marked.unwrap();
    assert!(marked.ts_ns >= asked && marked.src == mlv_core::Source::Launcher, "stamped by serve: {marked:?}");
    // The threads named for scans, by thread ID.
    let scan_threads = || -> Vec<u32> {
        let tasks = std::fs::read_dir("/proc/self/task").unwrap();
        tasks
            .filter_map(|t| {
                let t = t.ok()?;
                let comm = std::fs::read_to_string(t.path().join("comm")).ok()?;
                if comm.trim() != "mlv-serve-scan" {
                    return None;
                }
                t.file_name().to_str()?.parse().ok()
            })
            .collect()
    };
    // Not one of a test that ran before and is still ending.
    let earlier: std::collections::BTreeSet<u32> = scan_threads().into_iter().collect();
    let mut seen = std::collections::BTreeSet::new();
    let mut look = || seen.extend(scan_threads().into_iter().filter(|t| !earlier.contains(t)));
    for id in 0..100 {
        assert!(ask(Request::Reach { id }));
        look();
    }
    let mut answered = std::collections::BTreeSet::new();
    while answered.len() < 100 {
        if let ToViewer::Reply { id, reply: Reply::Reach(_) } = frame(&mut reader) {
            answered.insert(id);
        }
        look();
    }
    assert_eq!(seen.len(), 1, "one thread made the scans: {seen:?}");
    drop((stream, reader, writer));
    server.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(socket.parent().unwrap());
}

/// A viewer looks for contents in steps, each from where the one before ended,
/// and what is found is there. What a viewer may not look for, as it would take
/// too long or is nothing at all, is refused, and the search after it is made.
#[test]
fn a_viewer_searches_memory_in_steps() {
    let _alone = lock(&SCANS);
    let (_program, pid, socket, server) = serve_sleep("search");
    let stream = connect(&socket);
    let mut reader = stream.try_clone().unwrap();
    greeting(&mut reader);
    let mut writer = stream.try_clone().unwrap();
    let mut ask = |request| -> Reply {
        wire::write_frame(&mut writer, &ToServer::For { pid, request }).unwrap();
        wait_for(&mut reader, |frame| match frame {
            ToViewer::Reply { reply, .. } => Some(reply),
            _ => None,
        })
    };
    for (what, why) in [(vec![], "there is nothing to search for"), (vec![0; 60 << 10], "61440 bytes are too many")] {
        let refused = ask(Request::Search { id: 1, what: Pattern::Bytes(what), from: 0, limit: 10 });
        assert!(matches!(&refused, Reply::Found(Err(e)) if e.starts_with(why)), "{refused:?}");
    }
    // The program's arguments, which the kernel put on its stack.
    let what = Pattern::Bytes(b"sleep\x001000\0".to_vec());
    let (mut from, mut hits, mut read) = (0, Vec::new(), 0);
    loop {
        let reply = ask(Request::Search { id: 2, what: what.clone(), from, limit: 10 });
        let Reply::Found(Ok(step)) = reply else { panic!("{reply:?}") };
        hits.extend(step.hits);
        read += step.read;
        match step.next {
            Some(next) => assert!(std::mem::replace(&mut from, next) < next, "the step went nowhere"),
            None => break,
        }
    }
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(read > 64 << 10, "{read} bytes were looked at");
    let there = ask(Request::Read { id: 3, addr: hits[0].at, len: hits[0].len });
    assert_eq!(there, Reply::Memory(Ok(b"sleep\x001000\0".to_vec())));
    drop((stream, reader, writer));
    server.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(socket.parent().unwrap());
}

/// A viewer asks what a block leads to, and serve goes by the blocks that its
/// own model has. Here they are parts of the program's stack: one with the
/// pointers to its arguments, which the kernel put there, and one with these.
#[test]
fn a_viewer_follows_pointers_from_a_block() {
    let program = Program::sleep();
    let pid = program.pid();
    let arguments = |_| {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let (_, stat) = stat.rsplit_once(") ").unwrap();
        // The 48th and the 49th field; the third comes first here.
        let mut fields = stat.split(' ').skip(45).map(|n| n.parse::<u64>().unwrap());
        (fields.next().unwrap(), fields.next().unwrap())
    };
    // The kernel puts them there after it closed the files of the program before,
    // which is what the start of a child waits for. Their end comes last.
    let arguments = (0..100_000).map(arguments).find(|(start, end)| start < end).expect("the program has arguments");
    let pointers = (arguments.0 - (16 << 10), arguments.0);
    let mut model = Model::default();
    let at = |ts, body| mlv_core::Event::new(ts, mlv_core::Source::Agent, body);
    model.apply(at(4, Body::HeapTraced { from_start: true }));
    for (ts, (start, end)) in [(5, pointers), (6, arguments)] {
        model.apply(at(ts, Body::Alloc { addr: start, size: end - start, stack: 0 }));
    }
    let (marks, _stream) = mpsc::sync_channel(16);
    let p = Arc::new(Process {
        pid,
        pin: Arc::new(target::Pin::new(pid).unwrap()),
        target: crate::collectors::summary(&target::inspect(pid).unwrap(), false),
        from_fork: false,
        can: (false, false, false),
        memory: ProcessMemory::new(pid),
        handles: Mutex::new(Some(Handles {
            focus: Arc::new(Focus::default()),
            marks,
            walker: None,
            capturer: None,
            pointers: None,
        })),
        stream: Mutex::new(Stream { model, ..Stream::default() }),
        collectors: Mutex::new(None),
        ended: AtomicBool::new(false),
        exited: AtomicBool::new(false),
        foreign: AtomicBool::new(false),
        asked: Mutex::new(Vec::new()),
        forwarder: Mutex::new(None),
    });
    let (viewer, mut theirs) = viewer_pair();
    p.handle(&viewer, Request::Ripples { id: 1, start: pointers.0, end: pointers.1 });
    let ToViewer::Reply { id: 1, reply: Reply::Ripples(Ok(found)) } = frame(&mut theirs) else { panic!("no reply") };
    let steps: Vec<_> = found.blocks.iter().map(|b| (b.start, b.end, b.step)).collect();
    assert_eq!(steps, [(pointers.0, pointers.1, 0), (arguments.0, arguments.1, 1)]);
    assert_eq!((found.at_ns, found.more), (6, false));
    // Nothing is mapped there that serve knows of: it does not go through the rest
    // of the address space.
    p.handle(&viewer, Request::Ripples { id: 2, start: arguments.1, end: u64::MAX });
    let nothing = Ripples { at_ns: 6, ..Ripples::default() };
    assert_eq!(frame(&mut theirs), ToViewer::Reply { id: 2, reply: Reply::Ripples(Ok(nothing)) });
}

/// Every request a viewer makes is answered: scans that wait when the
/// program ends get an answer each, and so do requests made once it has
/// ended, or about a process serve does not serve. Serve reaps the program
/// it started, and says how it ended.
#[test]
fn requests_are_answered_when_the_program_ends() {
    let _alone = lock(&SCANS);
    let socket = std::env::temp_dir().join(format!("memlive-test-{}-ends.sock", std::process::id()));
    let args = ["memlive", "serve", "--socket", socket.to_str().unwrap(), "--", "sleep", "1000"];
    let (ServeTarget::Program(command), opts, poll, launch) = serve_args(&args) else { panic!("a program") };
    let server = std::thread::spawn(move || serve(Served::Started(&command, &launch), &poll, opts));
    let stream = connect(&socket);
    let mut reader = stream.try_clone().unwrap();
    let (_, processes) = greeting(&mut reader);
    let pid = processes[0].pid;
    assert!(processes[0].pointers, "serve may stop a program it started");
    let writer = Mutex::new(stream.try_clone().unwrap());
    let ask = |pid, request| wire::write_frame(&mut *lock(&writer), &ToServer::For { pid, request }).is_ok();
    let reach = |id| Request::Reach { id };
    // The scans wait while the test holds the lock that stopping a
    // program takes, and the program is killed meanwhile: one waits
    // for the lock in the scan thread, up to SCANS_WAITING behind it,
    // and the rest are refused at once.
    let scans = SCANS_WAITING as u64 + 2;
    {
        let _stopping = mlv_proc::stop::wait_lock();
        for id in 0..scans {
            assert!(ask(pid, reach(id)));
        }
        // SAFETY: plain signal delivery to the program serve started.
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    }
    // Each is answered, and none could stop the program.
    let (mut answered, mut exit) = (std::collections::BTreeMap::new(), None);
    while answered.len() < scans as usize || exit.is_none() {
        match frame(&mut reader) {
            ToViewer::Reply { id, reply: Reply::Reach(r) } => {
                assert!(r.is_err(), "{id}: {r:?}");
                assert!(answered.insert(id, r).is_none(), "{id} answered twice");
            }
            ToViewer::Events { events, .. } => {
                exit = exit.or(events.iter().find_map(|e| match e.body {
                    Body::Exit(info) => Some(info),
                    _ => None,
                }));
            }
            _ => {}
        }
    }
    assert!(answered.keys().copied().eq(0..scans), "{answered:?}");
    // Serve reaped the program it started, and says how it ended.
    assert_eq!(exit.unwrap().signal, Some(libc::SIGKILL), "{exit:?}");
    assert!(!Path::new(&format!("/proc/{pid}")).exists(), "the program was reaped");
    // Requests once it has ended: scans, a read, a search, a mark and a
    // copy, all answered that the program has ended, whatever process has its
    // pid by now; and requests about a process serve does not serve.
    assert!(ask(pid, reach(100)));
    assert!(ask(pid, Request::Read { id: 101, addr: 0x1000, len: 16 }));
    assert!(ask(pid, Request::Search { id: 103, what: Pattern::Bytes(vec![1]), from: 0, limit: 1 }));
    assert!(ask(pid, Request::Ripples { id: 104, start: 0x1000, end: 0x2000 }));
    let mark = |label: &str| {
        Request::Mark(mlv_core::Event::new(0, mlv_core::Source::Agent, Body::Mark { label: label.into() }))
    };
    assert!(ask(pid, mark("after")));
    assert!(ask(pid, Request::Capture(CaptureRequest { start: 0x1000, end: 0x2000, label: "after".into() })));
    assert!(ask(u32::MAX, reach(102)));
    assert!(ask(u32::MAX, mark("m")));
    let mut replies = std::collections::BTreeMap::new();
    let (mut refused, mut ended) = (None, Vec::new());
    while replies.len() < 5 || refused.is_none() || ended.len() < 2 {
        match frame(&mut reader) {
            ToViewer::Reply { id, reply } => {
                replies.insert(id, reply);
            }
            ToViewer::Warning { pid: u32::MAX, text } => refused = Some(text),
            ToViewer::Warning { pid: from, text }
                if from == pid
                    && (text.starts_with(mlv_core::MARK_NOT_SET) || text.starts_with(mlv_core::contents::NOT_KEPT)) =>
            {
                ended.push(text)
            }
            ToViewer::Events { events, .. } => {
                assert!(!events.iter().any(|e| matches!(e.body, Body::Mark { .. })), "a mark after the end: {events:?}")
            }
            _ => {}
        }
    }
    assert_eq!(replies[&100], Reply::Reach(Err(ENDED.into())));
    assert_eq!(replies[&101], Reply::Memory(Err(ENDED.into())));
    assert_eq!(replies[&103], Reply::Found(Err(ENDED.into())));
    assert_eq!(replies[&104], Reply::Ripples(Err(ENDED.into())));
    assert_eq!(
        ended,
        [format!("{}: {ENDED}", mlv_core::MARK_NOT_SET), format!("{} at after: {ENDED}", mlv_core::contents::NOT_KEPT)]
    );
    assert!(matches!(&replies[&102], Reply::Reach(Err(e)) if e.contains("does not collect")), "{:?}", replies[&102]);
    assert!(refused.as_ref().is_some_and(|t| t.starts_with(mlv_core::MARK_NOT_SET)), "{refused:?}");
    drop((stream, reader, writer));
    server.join().unwrap().unwrap();
}

/// What a viewer asked for and that is not made is said to it alone, as
/// a refusal is. Said to every viewer, a copy and a mark taken out as
/// coming after the process's end, and a copy that failed, would reach
/// interfaces that count the marks they wait for. Here one viewer asks
/// for a copy and another for a mark of the same label, both of which
/// come after the end.
#[test]
fn what_a_viewer_asked_for_and_was_not_made_is_said_to_it_alone() {
    let live = Program::sleep();
    let pid = live.pid();
    let (marks, marked) = mpsc::sync_channel(16);
    let (capturer, _copies) = mpsc::sync_channel(4);
    let p = Arc::new(Process {
        pid,
        pin: Arc::new(target::Pin::new(pid).unwrap()),
        target: crate::collectors::summary(&target::inspect(pid).unwrap(), false),
        from_fork: false,
        can: (false, false, true),
        memory: ProcessMemory::new(pid),
        handles: Mutex::new(Some(Handles {
            focus: Arc::new(Focus::default()),
            marks,
            walker: None,
            capturer: Some(capturer),
            pointers: None,
        })),
        stream: Mutex::default(),
        collectors: Mutex::new(None),
        ended: AtomicBool::new(false),
        exited: AtomicBool::new(false),
        foreign: AtomicBool::new(false),
        asked: Mutex::new(Vec::new()),
        forwarder: Mutex::new(None),
    });
    let ((copier, _copier_end), (marker, _marker_end)) = (viewer_pair(), viewer_pair());
    let label: Arc<str> = "mark 1".into();
    let copy = CaptureRequest { start: 0x1010, end: 0x1800, label: label.clone() };
    p.handle(&copier, Request::Capture(copy.clone()));
    let mark = mlv_core::Event::new(0, mlv_core::Source::Launcher, Body::Mark { label: label.clone() });
    p.handle(&marker, Request::Mark(mark));
    let Ok(Message::Events(mut mark)) = marked.try_recv() else { panic!("the mark was not taken") };
    let at = |ts, body| mlv_core::Event::new(ts, mlv_core::Source::Launcher, body);
    let made = mlv_core::contents::Capture::new(0x1000, 0x2000, label.clone());
    let mut events = vec![
        at(5, Body::Exit(mlv_core::ExitInfo::default())),
        at(6, Body::Mark { label: label.clone() }),
        at(6, Body::Contents(Arc::new(made))),
        mark.remove(0),
    ];
    let out = p.unless_ended(&mut events, &Model::default());
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(out.notes.is_empty(), "said to every viewer: {:?}", out.notes);
    let told: Vec<(bool, String)> = out
        .answers
        .into_iter()
        .map(|(v, frame)| match frame {
            ToViewer::Warning { text, .. } => (Arc::ptr_eq(&v, &copier), text),
            other => panic!("not a warning: {other:?}"),
        })
        .collect();
    assert_eq!(
        told,
        [
            (true, format!("{} at mark 1: {ENDED}", mlv_core::contents::NOT_KEPT)),
            (false, format!("{}: {ENDED}", mlv_core::MARK_NOT_SET)),
        ]
    );
    // A copy that failed, as the copier says it, is known by its asker.
    p.handle(&copier, Request::Capture(copy.clone()));
    let failed = copy.not_kept("the process has exited");
    let asker = p.asker(|a| matches!(a, Asking::Copy(r) if failed.starts_with(&r.not_kept(""))));
    assert!(asker.flatten().is_some_and(|v| Arc::ptr_eq(&v, &copier)));
}
