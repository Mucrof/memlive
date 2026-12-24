//! What `memlive record` leaves behind, and what it says of it: every crash that
//! a flight recorder saves is kept, a save that fails is no success, two
//! memlives never write one file, and the processes that the program starts are
//! said not to be recorded.
#![cfg(feature = "collect")]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use mlv_core::Body;
use mlv_format::{Player, Reader};
use mlv_testkit::{Need, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// A directory of the test's own, removed when dropped. Anyone may write in it:
/// as root, memlive writes its files as the user who ran sudo.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-record-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        Dir(dir)
    }

    /// A copy of the shell, which belongs to no package: a crash reporter such as
    /// Ubuntu's apport then writes no report of its crash. `cp` makes it. If this process
    /// did, what the other tests start meanwhile would have the copy open for writing
    /// until it executes, and the kernel executes no such file (ETXTBSY).
    fn victim(&self) -> PathBuf {
        let victim = self.0.join("victim");
        assert!(Command::new("cp").arg("/bin/sh").arg(&victim).status().unwrap().success());
        victim
    }

    fn files(&self) -> Vec<String> {
        let files = std::fs::read_dir(&self.0).unwrap();
        let mut names: Vec<String> = files.map(|f| f.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A `memlive record` that runs, and its program: both end with the test, even
/// one that fails while they wait for it. They stay in the process group of the
/// test, so that a signal which `timeout` or Ctrl-C sends there ends them too.
struct Recording(Option<Child>);

impl Drop for Recording {
    fn drop(&mut self) {
        if let Some(mut memlive) = self.0.take() {
            for program in children(memlive.id()) {
                // SAFETY: a plain system call; the pid is that of memlive's
                // program, which nothing but memlive reaps.
                unsafe { libc::kill(program as libc::pid_t, libc::SIGKILL) };
            }
            let _ = memlive.kill();
            let _ = memlive.wait();
        }
    }
}

/// The children of process `pid`.
fn children(pid: u32) -> Vec<u32> {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else { return Vec::new() };
    tasks
        .flatten()
        .filter_map(|t| std::fs::read_to_string(t.path().join("children")).ok())
        .flat_map(|c| c.split_whitespace().filter_map(|p| p.parse().ok()).collect::<Vec<u32>>())
        .collect()
}

/// Starts `memlive record` with `args`, to run `program`.
fn record(args: &[&str], output: &Path, program: &[&str]) -> Recording {
    let mut cmd = Command::new(MEMLIVE);
    cmd.arg("record").args(args).arg("-o").arg(output).arg("--").args(program);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    Recording(Some(cmd.spawn().unwrap()))
}

/// Waits for `memlive` to end: whether it went well, and what it said.
fn ended(memlive: Recording) -> (bool, String) {
    let (status, said) = ended_with(memlive);
    (status.success(), said)
}

fn ended_with(mut memlive: Recording) -> (ExitStatus, String) {
    let out = memlive.0.take().unwrap().wait_with_output().unwrap();
    (out.status, String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned())
}

fn wait_until(what: &str, mut is: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !is() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Whether the recording at `path` ends with its program killed by SIGSEGV.
fn holds_a_crash(path: &Path) -> bool {
    let mut player = Player::new(Reader::open(path).unwrap_or_else(|e| panic!("{e:#}")));
    let mut crashed = false;
    player
        .for_each_event(|e| crashed |= matches!(&e.body, Body::Exit(info) if info.signal == Some(libc::SIGSEGV)))
        .unwrap();
    crashed
}

/// A supervisor starts the flight recorder again after each crash, which it sees
/// by how memlive ends, and always with the same `-o`: every crash is kept, in a
/// file that memlive names.
#[test]
fn the_flight_recorder_keeps_every_crash() {
    let dir = Dir::new("crashes");
    let victim = dir.victim();
    let output = dir.0.join("crash.mlvr");
    for (n, name) in ["crash.mlvr", "crash-2.mlvr", "crash-3.mlvr"].into_iter().enumerate() {
        let kept: Vec<Vec<u8>> =
            (1..=n).map(|n| std::fs::read(mlv_format::output::numbered(&output, n as u32)).unwrap()).collect();
        let program = [victim.to_str().unwrap(), "-c", "kill -SEGV $$"];
        let (status, said) = ended_with(record(&["--keep-last", "30s"], &output, &program));
        assert_eq!(status.signal(), Some(libc::SIGSEGV), "{said}");
        let saved = dir.0.join(name);
        assert!(said.contains(&format!("saves them to {} (", saved.display())), "{said}");
        assert!(said.contains(&format!("memlive replay {} (the program was killed", saved.display())), "{said}");
        assert_eq!(said.contains("crash.mlvr exists already"), n > 0, "{said}");
        assert!(holds_a_crash(&saved), "{name}");
        for (n, kept) in kept.iter().enumerate() {
            let earlier = mlv_format::output::numbered(&output, n as u32 + 1);
            assert!(&std::fs::read(&earlier).unwrap() == kept, "{} was replaced", earlier.display());
        }
    }
    assert_eq!(dir.files(), ["crash-2.mlvr", "crash-3.mlvr", "crash.mlvr", "victim"]);
}

/// A crash that could not be saved is told, by the exit status too, and what
/// was recorded of it stays: here in the hidden file, in a directory where
/// nothing can be made or renamed any more.
#[test]
fn a_crash_that_cannot_be_saved_is_no_success() {
    let (dir, other) = (Dir::new("unsaved"), Dir::new("unsaved-go"));
    let victim = other.victim();
    let (output, go) = (dir.0.join("crash.mlvr"), other.0.join("go"));
    let script = format!("until [ -e {} ]; do sleep 0.05; done; kill -SEGV $$", go.display());
    let memlive = record(&["--keep-last", "30s"], &output, &[victim.to_str().unwrap(), "-c", &script]);
    let hidden = format!(".crash.mlvr.rolling-{}", memlive.0.as_ref().unwrap().id());
    wait_until("it records", || dir.files().contains(&hidden));
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o555)).unwrap();
    // SAFETY: geteuid has no preconditions.
    let anywhere = unsafe { libc::geteuid() } == 0 && std::env::var_os("SUDO_UID").is_none();
    std::fs::write(&go, b"").unwrap();
    let (status, said) = ended_with(memlive);
    if anywhere {
        return assert_eq!(status.signal(), Some(libc::SIGSEGV), "root writes where it likes: {said}");
    }
    assert_eq!(status.code(), Some(125), "{said}");
    assert!(said.contains("Error: the flight recorder could not save everything"), "{said}");
    assert!(said.contains("crash.mlvr failed: cannot open"), "{said}");
    let hidden = dir.0.join(hidden);
    assert!(said.contains(&format!("To replay it: memlive replay {}\n", hidden.display())), "{said}");
    assert!(holds_a_crash(&hidden), "{said}");

    // The next flight recorder deletes a file in which nothing can be read, but
    // this one was kept on purpose.
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let left = dir.0.join(".crash.mlvr.rolling-4194304");
    std::fs::write(&left, b"cut short").unwrap();
    // Both files are of the same user: memlive leaves those of others alone.
    std::os::unix::fs::chown(&left, Some(hidden.metadata().unwrap().uid()), None).unwrap();
    let (done, said) = ended(record(&["--keep-last", "30s"], &output, &["true"]));
    assert!(done && said.contains("nothing was saved, because no trigger fired"), "{said}");
    assert!(hidden.exists() && !left.exists(), "{:?}", dir.files());
}

/// A flight recorder that is killed cannot save anything, but its hidden file has
/// the last minutes. The next one with the same output keeps that file as a save.
#[test]
fn what_a_killed_flight_recorder_recorded_is_kept() {
    let dir = Dir::new("killed");
    let (output, go) = (dir.0.join("crash.mlvr"), dir.0.join("go"));
    let script = format!("until [ -e {} ]; do sleep 0.05; done", go.display());
    let mut memlive = record(&["--keep-last", "30s"], &output, &["sh", "-c", &script]);
    let killed = memlive.0.as_mut().unwrap();
    let hidden = dir.0.join(format!(".crash.mlvr.rolling-{}", killed.id()));
    wait_until("it records", || Reader::open(&hidden).is_ok_and(|r| Player::new(r).total_events() > 0));
    killed.kill().unwrap();
    killed.wait().unwrap();
    // Its program goes on without it, and ends now.
    std::fs::write(&go, b"").unwrap();

    let (done, said) = ended(record(&["--keep-last", "30s"], &output, &["true"]));
    let kept = format!(
        "an earlier flight recorder was killed, but the last part that it recorded is in {0}. Its index is missing. To \
         repair it: memlive repair {0}\n",
        output.display()
    );
    assert!(done && said.contains(&kept), "{said}");
    let next = dir.0.join("crash-2.mlvr");
    assert!(said.contains(&format!("saves them to {} (", next.display())), "{said}");
    assert_eq!(Reader::open(&output).unwrap().header().target_name, "sh");
    assert_eq!(dir.files(), ["crash.mlvr", "go"]);
}

/// Where the flight recorder cannot write, it says so and blames no file
/// system, and its program never runs. Under sudo, that goes by what the user
/// may write.
#[test]
fn the_flight_recorder_says_why_it_cannot_start() {
    let dir = Dir::new("closed");
    let ran = dir.0.join("ran");
    let closed = dir.0.join("closed");
    std::fs::create_dir(&closed).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o555)).unwrap();
    // SAFETY: geteuid has no preconditions.
    let anywhere = unsafe { libc::geteuid() } == 0 && std::env::var_os("SUDO_UID").is_none();
    let missing = (dir.0.join("none"), "No such file or directory");
    let refused = [Some(missing), (!anywhere).then_some((closed, "Permission denied"))];
    for (place, why) in refused.into_iter().flatten() {
        let output = place.join("crash.mlvr");
        let (done, said) = ended(record(&["--keep-last", "30s"], &output, &["touch", ran.to_str().unwrap()]));
        let told = format!("Error: cannot start the recording at {}: {why}\n", output.display());
        assert!(!done && said.contains(&told), "{said}");
        assert!(!ran.exists(), "its program ran");
    }
}

/// While one memlive records to a file, another does not: it says so, and its
/// program never runs.
#[test]
fn a_file_being_recorded_is_not_given_to_a_second_memlive() {
    let dir = Dir::new("twice");
    let (output, go, ran) = (dir.0.join("s.mlvr"), dir.0.join("go"), dir.0.join("ran"));
    let script = format!("until [ -e {} ]; do sleep 0.05; done", go.display());
    let first = record(&[], &output, &["sh", "-c", &script]);
    wait_until("it records", || Reader::open(&output).is_ok_and(|r| Player::new(r).total_events() > 0));
    let (done, said) = ended(record(&[], &output, &["touch", ran.to_str().unwrap()]));
    assert!(!done && said.contains("another memlive is still writing to it"), "{said}");
    assert!(!ran.exists(), "its program ran");
    std::fs::write(&go, b"").unwrap();
    let (done, said) = ended(first);
    assert!(done && !said.contains("replaces"), "{said}");
    let reader = Reader::open(&output).unwrap();
    assert!(!reader.was_recovered() && reader.holes().is_empty());
    assert_eq!(reader.header().target_name, "sh");

    // Once it is written, it is a file like any other that the user names.
    let (done, said) = ended(record(&[], &output, &["true"]));
    assert!(done && said.contains("s.mlvr. This replaces the older file\n"), "{said}");
    assert_eq!(Reader::open(&output).unwrap().header().target_name, "true");
    // Where nothing can be written, no program runs either.
    let nowhere = dir.0.join("none/s.mlvr");
    let (done, said) = ended(record(&[], &nowhere, &["touch", ran.to_str().unwrap()]));
    assert!(!done && said.contains("No such file or directory"), "{said}");
    assert!(!ran.exists(), "its program ran");
}

/// `record` traces one process. Of a script that runs the program meant, it
/// says that the program is not in the recording, however short it ran, and
/// how to record it as well.
#[test]
fn the_processes_that_a_program_starts_are_said_to_be_left_out() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let dir = Dir::new("wrapper");
    let output = dir.0.join("wrapper.mlvr");
    let (done, said) = ended(record(&[], &output, &["sh", "-c", "/bin/true; exit 0"]));
    assert!(done && said.contains("\n  not counted: the heap"), "{said}");
    assert!(said.contains("as well, use: memlive run -f --record FILE -- PROGRAM\n"), "{said}");
    let (done, said) = ended(record(&[], &output, &["true"]));
    assert!(done && said.contains("memlive: the heap of pid "), "{said}");
    assert!(!said.contains("not counted") && !said.contains("only records one process"), "{said}");
}

/// The kernel maps a program that another one executes, and no system call tells of it.
/// As root, the mappings are read every two seconds: here only after the recording's end,
/// were they not read as the program executes.
#[test]
fn a_program_that_a_shell_executes_is_recorded_with_its_mappings() {
    let dir = Dir::new("executes");
    let (output, program, pipe) = (dir.0.join("executes.mlvr"), dir.victim(), dir.0.join("pipe"));
    let (program, pipe) = (program.to_str().unwrap(), pipe.to_str().unwrap());
    // It waits for a line that never comes, without a process of its own.
    let script = r#"mkfifo "$1"; sleep 0.2; exec "$0" -c 'read -r _ <>"$0"' "$1""#;
    let (done, said) = ended(record(&["--duration", "1"], &output, &["sh", "-c", script, program, pipe]));
    assert!(done, "{said}");
    let mut player = Player::new(Reader::open(&output).unwrap());
    player.seek_index(player.total_events()).unwrap();
    let model = player.model();
    let names: Vec<_> = model.vmas().filter_map(|v| v.name.as_deref()).collect();
    assert!(names.contains(&program), "after {:?}: {names:#?}", model.execs());
    assert_eq!(model.drift_bytes(), 0, "nothing was missed");
}

/// A filtered recording leaves blocks out. The report names them beside those that it
/// counts.
#[test]
fn the_report_of_a_filtered_recording_says_which_blocks_it_has() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let dir = Dir::new("filtered");
    let args = ["--level", "filtered", "--min-alloc", "4K"];
    let program = ["sh", "-c", "x=$(printf %20000d 1); exit 0"];
    let (done, said) = ended(record(&args, &dir.0.join("filtered.mlvr"), &program));
    let left_out = "\n  not counted: other blocks, because the recording only keeps blocks of at least 4 KiB\n";
    assert!(done && said.contains(left_out), "{said}");
}

/// The summary that `record` prints and the report of its recording tell the
/// moment of the peak alike: both count from the first event.
#[test]
fn the_summary_counts_time_as_the_report_does() {
    if !mlv_trace::agent::built_in() {
        return skip(Need::Agent, "memlive was built without the preload agent");
    }
    let dir = Dir::new("peak");
    let output = dir.0.join("peak.mlvr");
    let started = Instant::now();
    let (done, said) = ended(record(&[], &output, &["sh", "-c", "sleep 0.1; x=$(printf %20000d 1); exit 0"]));
    let took = started.elapsed().as_secs_f64();
    assert!(done, "{said}");
    let line = said.lines().find_map(|l| l.strip_prefix("  peak: ")).unwrap_or_else(|| panic!("no peak: {said}"));
    let out = Command::new(MEMLIVE).args(["export", "--format", "html", "-o", "-"]).arg(&output).output().unwrap();
    let html = String::from_utf8_lossy(&out.stdout);
    assert!(html.contains(&format!("Peak: {line}")), "{line}: {html}");
    let at = line.split_once(" live at +").and_then(|(_, rest)| rest.split_once('s')?.0.parse::<f64>().ok());
    assert!(at.is_some_and(|at| (0.1..took).contains(&at)), "{line}, in {took:.3} s");
}

/// The time that `record` says is the one asked for, to the tenth as in the
/// report, without what stopping took.
#[test]
fn the_summary_says_for_how_long_it_recorded() {
    let dir = Dir::new("long");
    let (done, said) = ended(record(&["--duration", "1.2"], &dir.0.join("long.mlvr"), &["sleep", "4"]));
    assert!(done, "{said}");
    let line = said.lines().find_map(|l| l.strip_prefix("recorded for ")?.strip_suffix(" s"));
    let seconds: f64 = line.and_then(|l| l.parse().ok()).unwrap_or_else(|| panic!("no time: {said}"));
    assert!((1.2..2.0).contains(&seconds), "{said}");
}

/// A recording has the kernel's name for the boot that it was made in: event
/// times count from it.
#[test]
fn a_recording_says_which_boot_it_was_made_in() {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
    let dir = Dir::new("boot");
    let output = dir.0.join("boot.mlvr");
    let (done, said) = ended(record(&[], &output, &["true"]));
    assert!(done, "{said}");
    assert_eq!(Reader::open(&output).unwrap().header().origin.boot, boot.trim());
}
