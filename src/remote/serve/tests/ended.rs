//! Tests of what serve neither reads nor sends of a process that has
//! ended, or that has come to run as another user.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, mpsc};

use mlv_core::focus::Focus;
use mlv_core::search::Pattern;
use mlv_core::{Body, Model};
use mlv_format::wire::{Reply, Request, ToViewer};
use mlv_proc::search::ITSELF;
use mlv_proc::{ProcessMemory, target};

use super::*;
use crate::remote::serve::process::{ENDED, Handles, Unsent};

/// What serve reads of a process by its pid is the process's only while it
/// has not ended: once the pid names another process, as when the program
/// ended and a later one got its pid, a read, a scan and a search are
/// refused, and a copy of memory and a heap walk made by the pid are taken out
/// of the stream, with the copy's mark, each with a warning. The process
/// served here holds a pin of one that has ended, and the pid of one that runs.
#[test]
fn nothing_is_read_once_the_pid_names_another_process() {
    let _alone = lock(&SCANS);
    let ended = {
        let mut c = std::process::Command::new("true").spawn().expect("starting true");
        let pin = target::Pin::new(c.id()).unwrap();
        c.wait().unwrap();
        pin
    };
    let live = Program::sleep();
    let pid = live.pid();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let stack = maps
        .lines()
        .find(|l| l.ends_with("[stack]"))
        .and_then(|l| u64::from_str_radix(l.split('-').next()?, 16).ok())
        .expect("the stack of sleep");
    let (marks, _stream) = mpsc::sync_channel(16);
    let p = Arc::new(Process {
        pid,
        pin: Arc::new(ended),
        target: crate::collectors::summary(&target::inspect(pid).unwrap(), false),
        from_fork: false,
        can: (false, true, false),
        memory: ProcessMemory::new(pid),
        handles: Mutex::new(Some(Handles {
            focus: Arc::new(Focus::default()),
            marks,
            walker: None,
            capturer: None,
            pointers: Some(Arc::new(mlv_proc::pointers::ProcessPointers::new(pid))),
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
    p.handle(&viewer, Request::Read { id: 1, addr: stack, len: 16 });
    p.handle(&viewer, Request::Reach { id: 2 });
    p.handle(&viewer, Request::Search { id: 3, what: Pattern::Bytes(b"sleep".to_vec()), from: 0, limit: 1 });
    p.handle(&viewer, Request::Ripples { id: 4, start: stack, end: stack + 16 });
    let mut replies = std::collections::BTreeMap::new();
    while replies.len() < 4 {
        if let ToViewer::Reply { id, reply } = frame(&mut theirs) {
            replies.insert(id, reply);
        }
    }
    assert_eq!(replies[&1], Reply::Memory(Err(ENDED.into())));
    assert_eq!(replies[&2], Reply::Reach(Err(ENDED.into())));
    assert_eq!(replies[&3], Reply::Found(Err(ENDED.into())));
    assert_eq!(replies[&4], Reply::Ripples(Err(ENDED.into())));
    // A copy, with its mark, and a walk, made by the pid; a mark of the
    // user's and an allocation stay.
    let at = |ts, body| mlv_core::Event::new(ts, mlv_core::Source::Launcher, body);
    let copy = mlv_core::contents::Capture::new(stack, stack + 4096, "mark 2".into());
    let mut events = vec![
        at(5, Body::Mark { label: "mark 1".into() }),
        at(6, Body::Mark { label: "mark 2".into() }),
        at(6, Body::Contents(Arc::new(copy))),
        at(7, Body::HeapWalk(Arc::default())),
        at(8, Body::Alloc { addr: 0x1000, size: 16, stack: 0 }),
    ];
    let notes = p.unless_ended(&mut events, &Model::default()).notes;
    assert_eq!(events.iter().map(|e| e.ts_ns).collect::<Vec<_>>(), [5, 8], "{events:?}");
    let texts: Vec<String> = notes
        .into_iter()
        .map(|n| match n {
            ToViewer::Warning { pid: from, text } if from == pid => text,
            other => panic!("not a warning of the process: {other:?}"),
        })
        .collect();
    assert_eq!(
        texts,
        [
            format!("{} at mark 2: {ENDED}", mlv_core::contents::NOT_KEPT),
            format!("memlive could not walk the heap: {ENDED}")
        ]
    );
}

/// Nothing of a process's stream after its end reaches a viewer: as root,
/// eBPF goes on tracing by the pid of a process that has ended, and serve
/// must not send what it traced of the process given that pid next, root's
/// maybe, to every viewer. What follows the end, in its batch and in later
/// ones, is taken out; of what a viewer waits for, a copy and a heap walk
/// are said not to be made, and a viewer's mark not to be set. The names of
/// the stacks seen before the end stay, which the symbolizer gives later,
/// after the end for most stacks of a program that ends at once. So does what
/// the agent told, which comes after the end if its reader is late, and what
/// tracing costs, which comes every second for as long as serve runs: counted,
/// it would have every viewer warned as often. What else is taken out is
/// counted.
#[test]
fn nothing_after_the_end_reaches_a_viewer() {
    let live = Program::sleep();
    let pid = live.pid();
    let (marks, _stream) = mpsc::sync_channel(16);
    let p = Process {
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
        stream: Mutex::default(),
        collectors: Mutex::new(None),
        ended: AtomicBool::new(false),
        exited: AtomicBool::new(false),
        foreign: AtomicBool::new(false),
        asked: Mutex::new(Vec::new()),
        forwarder: Mutex::new(None),
    };
    let at = mlv_core::Event::new;
    let (launcher, ebpf, agent) = (mlv_core::Source::Launcher, mlv_core::Source::Ebpf, mlv_core::Source::Agent);
    let copy = mlv_core::contents::Capture::new(0x1000, 0x2000, "copy".into());
    let names = |id, name: &str| Body::StackNames { id, names: vec![name.into()] };
    let cost = || Body::TracerCost { calls: 5, sampled: 0, sampled_ns: 1174, blocked_ns: 0 };
    // A stack an earlier batch brought.
    let mut model = Model::default();
    model.apply_ref(&at(1, ebpf, Body::Stack { id: 3, frames: vec![0x40_1000], cut: false }));
    let mut events = vec![
        at(4, ebpf, Body::Stack { id: 1, frames: vec![0x40_1010], cut: false }),
        at(5, ebpf, Body::Alloc { addr: 0x1000, size: 16, stack: 1 }),
        at(6, mlv_core::Source::ProcPoll, Body::Exit(mlv_core::ExitInfo::default())),
        // What the program did before its end, which its agent told late.
        at(2, agent, Body::Stack { id: 4, frames: vec![0x40_1020], cut: false }),
        at(2, agent, Body::Alloc { addr: 0x5000, size: 8, stack: 4 }),
        at(3, agent, Body::ExitScan(Arc::new(mlv_core::leaks::ExitScan::nothing("too many threads")))),
        // Of the process that got the pid next.
        at(7, ebpf, Body::Stack { id: 2, frames: vec![0x50_1000], cut: false }),
        at(7, ebpf, Body::Alloc { addr: 0x2000, size: 32, stack: 2 }),
        // Names of the stacks seen before the end, and of one after.
        at(8, ebpf, names(1, "main")),
        at(8, ebpf, names(2, "other")),
        at(8, ebpf, names(3, "work")),
        at(8, ebpf, names(4, "late")),
        // Of a viewer's, which serve took as the process ended.
        at(9, launcher, Body::Mark { label: "late".into() }),
        at(10, launcher, Body::Mark { label: "copy".into() }),
        at(10, launcher, Body::Contents(Arc::new(copy))),
        at(11, launcher, Body::HeapWalk(Arc::default())),
        at(11, agent, cost()),
    ];
    let texts = |notes: Vec<ToViewer>| -> Vec<String> {
        notes
            .into_iter()
            .map(|n| match n {
                ToViewer::Warning { pid: from, text } if from == pid => text,
                other => panic!("not a warning of the process: {other:?}"),
            })
            .collect()
    };
    let out = p.unless_ended(&mut events, &model);
    let kept: Vec<(u64, Option<u32>)> = events
        .iter()
        .map(|e| match e.body {
            Body::StackNames { id, .. } => (e.ts_ns, Some(id)),
            _ => (e.ts_ns, None),
        })
        .collect();
    let of_agent = [(2, None), (2, None), (3, None)];
    let named = [(8, Some(1)), (8, Some(3)), (8, Some(4))];
    let expected = [&[(4, None), (5, None), (6, None)][..], &of_agent, &named, &[(11, None)]];
    assert_eq!(kept, expected.concat(), "{events:?}");
    // The other stack, its names and its allocation.
    assert_eq!((out.unsent, out.why), (3, ENDED));
    assert_eq!(
        texts(out.notes),
        [
            format!("{}: {ENDED}", mlv_core::MARK_NOT_SET),
            format!("{} at copy: {ENDED}", mlv_core::contents::NOT_KEPT),
            format!("memlive could not walk the heap: {ENDED}")
        ]
    );
    // Once forward has sent the end, nothing of later batches either.
    p.exited();
    let mut later = vec![
        at(12, ebpf, Body::Alloc { addr: 0x3000, size: 64, stack: 0 }),
        mlv_core::Event::warning(13, mlv_core::Collector::Ebpf, "about the process that got the pid"),
        at(14, ebpf, names(3, "work")),
        at(5, agent, Body::ExitScan(Arc::new(mlv_core::leaks::ExitScan::nothing("too many threads")))),
        at(15, agent, cost()),
        at(15, ebpf, cost()),
    ];
    let out = p.unless_ended(&mut later, &model);
    assert_eq!(texts(out.notes), Vec::<String>::new());
    assert_eq!(later.iter().map(|e| e.ts_ns).collect::<Vec<_>>(), [14, 5, 15, 15], "{later:?}");
    assert_eq!(out.unsent, 2);
}

/// What serve did not send for coming after a process's end is said,
/// how many in all, at most once a second while more comes, and what
/// is left once the stream ends.
#[test]
fn events_not_sent_after_the_end_are_counted_and_said() {
    let mut unsent = Unsent::default();
    assert_eq!(unsent.add(0, ENDED), None);
    let said = unsent.add(2, ENDED).expect("said at once");
    assert!(said.contains(" 2 events ") && said.contains("after the end of this process"), "{said}");
    assert_eq!(unsent.add(3, ENDED), None, "said again within the second");
    let rest = unsent.rest().expect("the rest, as the stream ends");
    assert!(rest.contains(" 5 events "), "{rest}");
    assert_eq!(unsent.rest(), None);
    let other = Unsent::default().add(1, ANOTHER_USER).unwrap();
    assert!(other.contains(" 1 event ") && other.contains("another user"), "{other}");
}

/// A process that comes to run as another user, one its own may not read,
/// is served no more from then on: a process served that executed a
/// set-user-ID program must not stay readable, as root, by any process of
/// its user. Here the program makes itself undumpable, which gives its
/// files in /proc to root as a set-user-ID program's are: a read of its
/// memory and a search in it are refused, saying why, its stream is cut at
/// the program it executed, and nothing of later batches is sent.
#[test]
fn a_process_that_comes_to_run_as_another_user_is_served_no_more() {
    use std::io::{BufRead, Write};
    let script = "import ctypes, sys, time\nprint('ready', flush=True)\nsys.stdin.readline()\n\
                  ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)\nprint('undumpable', flush=True)\ntime.sleep(1000)";
    let mut child = std::process::Command::new("python3")
        .args(["-c", script])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("starting python3");
    let (mut said, mut tell) = (std::io::BufReader::new(child.stdout.take().unwrap()).lines(), child.stdin.take());
    let program = Program(child);
    assert_eq!(said.next().unwrap().unwrap(), "ready");
    let pid = program.pid();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let stack = maps
        .lines()
        .find(|l| l.ends_with("[stack]"))
        .and_then(|l| u64::from_str_radix(l.split('-').next()?, 16).ok())
        .expect("the stack of python3");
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
        stream: Mutex::default(),
        collectors: Mutex::new(None),
        ended: AtomicBool::new(false),
        exited: AtomicBool::new(false),
        foreign: AtomicBool::new(false),
        asked: Mutex::new(Vec::new()),
        forwarder: Mutex::new(None),
    });
    let (viewer, mut theirs) = viewer_pair();
    let mut read = |id| {
        p.handle(&viewer, Request::Read { id, addr: stack, len: 16 });
        wait_for(&mut theirs, |frame| match frame {
            ToViewer::Reply { id: of, reply } if of == id => Some(reply),
            _ => None,
        })
    };
    assert!(matches!(read(1), Reply::Memory(Ok(ref bytes)) if bytes.len() == 16));
    let search = || Request::Search { id: 3, what: Pattern::Bytes(b"undumpable".to_vec()), from: 0, limit: 1 };
    let found = |viewer: &Arc<Viewer>, theirs: &mut UnixStream| {
        p.handle(viewer, search());
        wait_for(theirs, |frame| match frame {
            ToViewer::Reply { reply: Reply::Found(found), .. } => Some(found),
            _ => None,
        })
    };
    // A viewer that is the program itself holds what it looks for.
    let (ours, mut its_own) = UnixStream::pair().unwrap();
    let itself = Viewer::start(&ours, Some(pid)).unwrap();
    assert_eq!(found(&itself, &mut its_own), Err(ITSELF.into()));
    writeln!(tell.as_mut().unwrap(), "go").unwrap();
    assert_eq!(said.next().unwrap().unwrap(), "undumpable");
    assert_eq!(read(2), Reply::Memory(Err(ANOTHER_USER.into())));
    assert_eq!(found(&viewer, &mut theirs), Err(ANOTHER_USER.into()));
    let at = |ts, body| mlv_core::Event::new(ts, mlv_core::Source::Ebpf, body);
    let alloc = |addr| Body::Alloc { addr, size: 16, stack: 0 };
    let mut events = vec![at(5, alloc(0x1000)), at(6, Body::Exec { name: "sudo".into() }), at(7, alloc(0x2000))];
    let out = p.unless_ended(&mut events, &Model::default());
    assert_eq!((out.unsent, out.why), (2, ANOTHER_USER));
    let notes: Vec<String> = out
        .notes
        .into_iter()
        .map(|n| match n {
            ToViewer::Warning { pid: from, text } if from == pid => text,
            other => panic!("not a warning of the process: {other:?}"),
        })
        .collect();
    assert_eq!(events.iter().map(|e| e.ts_ns).collect::<Vec<_>>(), [5], "{events:?}");
    assert_eq!(notes, [format!("memlive serve sends nothing more about this process: {ANOTHER_USER}")]);
    let mut later = vec![at(8, alloc(0x3000)), at(9, Body::Exec { name: "sleep".into() }), at(10, alloc(0x4000))];
    // Nor what its agent tells. What tracing costs is no event of the program.
    later.push(mlv_core::Event::new(11, mlv_core::Source::Agent, alloc(0x5000)));
    later.push(at(12, Body::TracerCost { calls: 5, sampled: 0, sampled_ns: 1174, blocked_ns: 0 }));
    let out = p.unless_ended(&mut later, &Model::default());
    assert_eq!((out.notes.len(), out.unsent), (0, 4));
    assert!(later.is_empty(), "{later:?}");
}
