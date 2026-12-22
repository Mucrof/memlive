//! The names of a stripped program, which are in its debug file: `lines`
//! (`cpp/lines.c`) is recorded with `memlive record` as it was built, and
//! stripped with its debug file where a debugger looks for it or on a
//! debuginfod server of the test's own. The sites of its blocks are the same,
//! functions, files and lines. The server is asked only with `--debuginfod`, and
//! never as root. `memlive doctor PID` says which of a program's files have
//! names, and whence.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use mlv_testkit::{Need, built, skip};

/// Whom memlive works for, and has the files fetched by: the user who runs
/// these tests, or ran sudo to do so.
fn user() -> (u32, u32) {
    let id = |name: &str| std::env::var(name).ok()?.parse().ok();
    // SAFETY: neither call has preconditions.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let sudo = || Some((id("SUDO_UID")?, id("SUDO_GID")?));
    (uid == 0).then(sudo).flatten().unwrap_or((uid, gid))
}

/// A directory of the test's own, removed when dropped. It is the user's.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-names-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let (uid, gid) = user();
        std::os::unix::fs::chown(&dir, Some(uid), Some(gid)).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A stripped program, alone in a directory of the test's own.
struct Stripped {
    program: PathBuf,
    /// Its debug file, and where its link leads.
    debug: Vec<u8>,
    place: PathBuf,
    /// The build ID of both.
    id: String,
}

impl Stripped {
    /// A copy in `dir` of `program`, which the build made, as its debug file.
    fn new(dir: &Dir, program: &str) -> Stripped {
        let (copy, debug) = (dir.0.join("program"), format!("{program}.debug"));
        std::fs::copy(program, &copy).unwrap();
        let place = dir.0.join(Path::new(&debug).file_name().unwrap());
        let debug = std::fs::read(debug).unwrap();
        let note = mlv_testkit::elf::section(&debug, ".note.gnu.build-id");
        let id = note[16..].iter().map(|b| format!("{b:02x}")).collect();
        Stripped { program: copy, debug, place, id }
    }

    /// `lines`, to be recorded; `None` once the test skipped.
    fn lines(dir: &Dir) -> Option<Stripped> {
        let program = built!("MLV_LINES_STRIPPED")?;
        if !mlv_trace::agent::built_in() {
            skip(Need::Agent, "memlive was built without the preload agent");
            return None;
        }
        Some(Stripped::new(dir, program))
    }
}

/// memlive, with files fetched kept in `dir`, and no server of the system's but
/// `server`; a proxy nobody is at, through which this machine is not asked.
fn memlive(dir: &Dir, server: &str) -> Command {
    let mut memlive = Command::new(common::memlive());
    memlive
        .env("DEBUGINFOD_URLS", server)
        .env("DEBUGINFOD_CACHE_PATH", dir.0.join("cache"))
        .env("http_proxy", "http://127.0.0.1:1")
        .env_remove("MEMLIVE_DEBUGINFOD");
    memlive
}

/// Records `program` with `options`; see [`memlive`] for the rest.
fn record(dir: &Dir, program: &Path, options: &[&str], server: &str) -> (Output, PathBuf) {
    let recording = dir.0.join("lines.mlvr");
    let out = memlive(dir, server)
        .arg("record")
        .args(options)
        .arg("-o")
        .arg(&recording)
        .arg("--")
        .arg(program)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "record: {}", String::from_utf8_lossy(&out.stderr));
    (out, recording)
}

/// The sites of the blocks in a recording, by the blocks' sizes: the function,
/// whether it was inlined, its file and line.
fn sites(recording: &Path) -> BTreeMap<u64, (String, bool, Option<String>, u32)> {
    let mut player = mlv_format::Player::new(mlv_format::Reader::open(recording).unwrap());
    player.seek_index(player.total_events()).unwrap();
    let heap = player.model().heap();
    let mut sites = BTreeMap::new();
    for (_, al) in heap.allocations().filter(|(_, al)| [48, 1000, 3000].contains(&al.size)) {
        let site = heap.stack(al.stack).and_then(|st| st.site_line()).expect("a site");
        sites.insert(al.size, (site.function.to_string(), site.inlined, site.file.map(|f| f.to_string()), site.line));
    }
    assert_eq!(sites.len(), 3, "{sites:?}");
    sites
}

/// The sites with the program as it was built, which says them itself.
fn as_built(dir: &Dir) -> BTreeMap<u64, (String, bool, Option<String>, u32)> {
    let (_, recording) = record(dir, Path::new(built!("MLV_LINES").expect("built")), &[], "");
    let sites = sites(&recording);
    assert_eq!((&*sites[&48].0, &*sites[&1000].0), ("make_node", "build"));
    assert!(sites.values().all(|(_, _, file, line)| file.is_some() && *line > 0), "{sites:?}");
    sites
}

/// Whether each site has a place in the program's file in place of a function:
/// "program+0x1234".
fn nameless(sites: &BTreeMap<u64, (String, bool, Option<String>, u32)>) -> bool {
    let place = |text: &str| text.strip_prefix("program+0x").is_some_and(|at| u64::from_str_radix(at, 16).is_ok());
    sites.values().all(|(function, _, file, _)| place(function) && file.is_none())
}

#[test]
fn a_stripped_program_is_recorded_with_the_names_of_its_debug_file() {
    let dir = Dir::new("recorded");
    let Some(lines) = Stripped::lines(&dir) else { return };
    let before = sites(&record(&dir, &lines.program, &[], "").1);
    assert!(nameless(&before), "named with no debug file: {before:?}");
    std::fs::write(&lines.place, &lines.debug).unwrap();
    assert_eq!(sites(&record(&dir, &lines.program, &[], "").1), as_built(&dir));
}

/// `doctor` names the build that would name a stripped program, and the debug
/// file that does, without acting on what a file's name asks of a terminal.
#[test]
fn doctor_says_what_names_the_functions_of_a_program() {
    let dir = Dir::new("doctor");
    let Some(program) = built!("MLV_POINTERS_STRIPPED") else { return };
    let Stripped { program: copy, debug, place, id } = Stripped::new(&dir, program);
    let program = dir.0.join("clears\u{1b}[2J");
    std::fs::rename(copy, &program).unwrap();
    // It waits for a line.
    let mut running = Command::new(&program).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
    let said = || {
        let out = memlive(&dir, "").args(["doctor", &running.id().to_string()]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(!text.contains('\u{1b}'), "{text:?}");
        let names = text.split("Names of the functions").nth(1).unwrap_or_else(|| panic!("{text}"));
        names.lines().find(|l| l.contains("clears")).unwrap_or_else(|| panic!("{text}")).to_string()
    };
    let before = said();
    std::fs::write(&place, &debug).unwrap();
    let after = said();
    running.kill().unwrap();
    running.wait().unwrap();
    let missing = format!("only exported functions; its debug file is not on this machine (build ID {id})");
    assert!(before.contains("✗") && before.ends_with(&missing), "{before}");
    assert!(after.contains("✓"), "{after}");
    assert!(after.ends_with(&format!("functions, files and lines, from {}", place.display())), "{after}");
}

/// Whose the socket of this machine is that has the port `port`.
fn user_at(port: u16) -> Option<u32> {
    let sockets = std::fs::read_to_string("/proc/net/tcp").unwrap();
    let port = format!(":{port:04X}");
    let mut sockets = sockets.lines().map(|line| line.split_whitespace().collect::<Vec<_>>());
    sockets.find(|fields| fields[1].ends_with(&port))?[7].parse().ok()
}

/// A debuginfod server of this machine's that has the debug file `file` of the
/// build `id`, and notes what it is asked for. The user asks, whoever memlive
/// runs as; where root works for itself, nobody does.
fn serve(id: &str, file: Vec<u8>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (url, has) = (format!("http://{}", listener.local_addr().unwrap()), format!("/buildid/{id}/debuginfo"));
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let noted = asked.clone();
    std::thread::spawn(move || {
        for connection in listener.incoming() {
            let mut connection = connection.unwrap();
            let asks = user_at(connection.peer_addr().unwrap().port());
            let mut lines = BufReader::new(&connection).lines().map(|l| l.unwrap());
            let path = lines.next().unwrap_or_default().split(' ').nth(1).unwrap_or_default().to_string();
            let _rest: Vec<String> = lines.take_while(|l| !l.is_empty()).collect();
            let may_ask = asks == Some(if user().0 == 0 { 65534 } else { user().0 });
            let (status, body) = match may_ask {
                true if path == has => ("200 OK", &file[..]),
                true => ("404 Not Found", &[][..]),
                false => ("403 Forbidden", &[][..]),
            };
            noted.lock().unwrap().push(path);
            let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = connection.write_all(&[head.as_bytes(), body].concat());
        }
    });
    (url, asked)
}

/// With a server in `DEBUGINFOD_URLS`, as distributions set it for everyone,
/// nothing is sent. With `--debuginfod` the server gives the names, though the
/// program ended in a moment: the recording waits for them. The file stays, and
/// names the program from then on, whoever fetched it.
#[test]
fn a_debug_file_is_fetched_only_where_the_user_says_so() {
    let dir = Dir::new("fetched");
    let Some(Stripped { program, debug, id, .. }) = Stripped::lines(&dir) else { return };
    if !std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).any(|d| d.join("curl").is_file()) {
        return skip(Need::Curl, "it fetches a debug file");
    }
    let (server, asked) = serve(&id, debug);
    let without = sites(&record(&dir, &program, &[], &server).1);
    assert!(nameless(&without), "named with no debug file: {without:?}");
    assert!(asked.lock().unwrap().is_empty(), "asked without being told to");
    assert!(!dir.0.join("cache").exists());

    let (out, recording) = record(&dir, &program, &["--debuginfod"], &server);
    assert_eq!(sites(&recording), as_built(&dir), "{}", String::from_utf8_lossy(&out.stderr));
    let paths = asked.lock().unwrap().clone();
    assert!(paths.contains(&format!("/buildid/{id}/debuginfo")), "{paths:?}");
    let mut once = paths.clone();
    once.sort();
    once.dedup();
    assert_eq!(once.len(), paths.len(), "asked twice: {paths:?}");
    let kept = dir.0.join("cache").join(&id).join("debuginfo").metadata().unwrap();
    assert!(kept.is_file() && kept.uid() == user().0, "{kept:?}");

    asked.lock().unwrap().clear();
    assert_eq!(sites(&record(&dir, &program, &[], &server).1), as_built(&dir));
    assert!(asked.lock().unwrap().is_empty(), "asked without being told to");
}
