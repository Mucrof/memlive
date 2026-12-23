//! `memlive view` without a socket finds what `memlive serve` offers this user.
#![cfg(feature = "collect")]

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use mlv_testkit::person::Person;
use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// How long a test waits for what is to happen.
const PATIENCE: Duration = Duration::from_secs(60);

/// A directory of the test's own, removed when dropped. Only its owner may enter it, as a
/// runtime directory.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-find-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A program, killed when dropped.
struct Running(Child);

impl Running {
    fn kill(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.kill();
    }
}

/// A process that `memlive serve` collects from, and the socket that serve printed. A
/// serve that is killed leaves its socket behind, which is removed when this is dropped.
struct Served {
    process: Running,
    serve: Running,
    socket: String,
}

impl Drop for Served {
    fn drop(&mut self) {
        self.serve.kill();
        let _ = fs::remove_file(&self.socket);
    }
}

impl Served {
    /// Starts the process as `person`, and serve as the test's own user.
    fn start(person: Option<&Person>, runtime: Option<&Dir>) -> Served {
        let mut sleep = Command::new("sleep");
        sleep.arg("300");
        if let Some(person) = person {
            person.runs(&mut sleep);
        }
        let process = Running(sleep.spawn().expect("starting a process"));
        let mut serve = Command::new(MEMLIVE);
        serve.arg("serve").arg(process.0.id().to_string()).stdin(Stdio::null()).stderr(Stdio::piped());
        if let Some(Dir(runtime)) = runtime {
            serve.env("XDG_RUNTIME_DIR", runtime);
        }
        let mut serve = Running(serve.spawn().expect("starting memlive serve"));
        let said = BufReader::new(serve.0.stderr.take().unwrap()).lines().map_while(Result::ok);
        let socket = said.filter_map(|line| Some(line.trim().strip_prefix("memlive view ")?.to_string())).next();
        Served { process, serve, socket: socket.expect("serve prints the socket") }
    }

    /// Waits until `view` shows this session and says so, or, if there are others on this
    /// machine, lists it.
    fn is_offered_by(&self, view: &mut Terminal) {
        let pid = self.process.0.id();
        let (shown, listed) = (format!("memlive · pid {pid} "), format!("memlive view {}", self.socket));
        view.until(&shown, |screen| screen.text().contains(&shown) || screen.text().contains(&listed));
        if view.screen.text().contains(&shown) {
            view.write(b"q");
            view.ends();
            let said = String::from_utf8_lossy(&view.written);
            assert!(said.contains(&format!("watching process {pid} (sleep 300) through {}", self.socket)), "{said}");
        }
    }
}

fn view(cmd: &mut Command) -> Terminal {
    Terminal::start(cmd.arg("view"), (200, 50), PATIENCE)
}

/// Of several sessions, view shows none: it lists the command for each. Then only one is
/// left, the other serve having been killed, which leaves its socket behind.
#[test]
fn view_shows_the_session_that_there_is_and_lists_several() {
    let runtime = Dir::new("several");
    let start = || Served::start(None, Some(&runtime));
    let (first, mut second) = (start(), start());
    let cmd = || {
        let mut cmd = Command::new(MEMLIVE);
        cmd.env("XDG_RUNTIME_DIR", &runtime.0);
        cmd
    };
    let mut several = view(&mut cmd());
    assert_eq!(several.status().code(), Some(1));
    let list = several.screen.text();
    for served in [&first, &second] {
        let entry = format!("  memlive view {}\n    process {} (sleep 300)\n", served.socket, served.process.0.id());
        assert!(list.contains(&entry), "{list}");
    }
    second.serve.kill();
    assert!(fs::exists(&second.socket).unwrap(), "a serve that is killed leaves its socket");
    let mut one = view(&mut cmd());
    first.is_offered_by(&mut one);
    assert!(!one.screen.text().contains(&second.socket), "{}", one.screen.text());
}

/// `sudo memlive serve` offers its session to the person who ran sudo. view finds it
/// without any help from the environment.
#[test]
fn view_finds_the_session_of_a_serve_that_is_root() {
    let Some(person) = Person::who_ran_sudo() else {
        return skip(Need::Sudo, "it serves as root for the user who ran sudo");
    };
    let served = Served::start(Some(&person), None);
    let mut cmd = Command::new(MEMLIVE);
    person.runs(cmd.env_remove("XDG_RUNTIME_DIR"));
    served.is_offered_by(&mut view(&mut cmd));
}
