//! With sudo, only memlive is root: a program that it starts runs as the person who ran
//! sudo, as if they had started it themselves. With `--as-root` the program is root too.
#![cfg(feature = "collect")]

use std::ffi::OsStr;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use mlv_core::{Body, ExitInfo};
use mlv_format::wire::{self, ToViewer};
use mlv_testkit::person::Person;
use mlv_testkit::terminal::Terminal;
use mlv_testkit::{Need, is_root, skip};

const MEMLIVE: &str = env!("CARGO_BIN_EXE_memlive");

/// What sudo, doas and pkexec put into the environment.
const TOLD: [&str; 6] = ["SUDO_UID", "SUDO_GID", "SUDO_USER", "SUDO_COMMAND", "PKEXEC_UID", "DOAS_USER"];

/// A directory of the test's own, removed when dropped. Anyone may write in it:
/// memlive writes its files as the user who ran sudo.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("memlive-run-as-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        Dir(dir)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// `memlive record OPTIONS -- PROGRAM`.
    fn record<S: AsRef<OsStr>>(&self, options: &[&str], program: &[S]) -> Command {
        let mut cmd = Command::new(MEMLIVE);
        cmd.arg("record").args(options).arg("-o").arg(self.file("r.mlvr")).arg("--").args(program);
        cmd.stdin(Stdio::null());
        cmd
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What [`SAYS_WHO`] prints for `person`, where HOME is `home`.
fn is_said_of(person: &Person, home: &str) -> String {
    said(person.uid, person.gid, &person.groups, [home, &person.name, &person.shell], false)
}

/// Has a shell print who it is, what root's powers it has, and what its environment
/// says of that.
const SAYS_WHO: &str = r#"grep -E '^(Uid|Gid|Groups|CapPrm|CapEff):' /proc/self/status
echo "$HOME $USER $LOGNAME $SHELL"; if env | grep -qE '^(SUDO|DOAS|PKEXEC)_'; then echo 'by sudo'; fi"#;

/// What [`SAYS_WHO`] prints for a user, `by_sudo` if sudo's variables are there.
fn said(uid: u32, gid: u32, groups: &[u32], [home, name, shell]: [&str; 3], by_sudo: bool) -> String {
    let groups: String = groups.iter().map(|g| format!("{g} ")).collect();
    // No capabilities, or all that the kernel has.
    let powers = if uid == 0 { root_has("CapEff") } else { "0000000000000000".into() };
    let by_sudo = if by_sudo { "by sudo\n" } else { "" };
    format!(
        "Uid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t{groups}\nCapPrm:\t{powers}\n\
         CapEff:\t{powers}\n{home} {name} {name} {shell}\n{by_sudo}"
    )
}

/// The value of `name` in this test's own status in /proc: root's.
fn root_has(name: &str) -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.split(':').next() == Some(name)).expect(name);
    line.split_once(":\t").unwrap().1.to_string()
}

fn printed(cmd: &mut Command) -> (String, String, Option<i32>) {
    let out = cmd.output().expect("starting memlive");
    let [printed, said] = [out.stdout, out.stderr].map(|text| String::from_utf8(text).unwrap());
    (printed, said, out.status.code())
}

/// The program is the person's: their user, group and other groups, none of root's
/// powers, and their environment, as far as sudo changed it. What was put into it on
/// purpose stays. The agent works in the program, and looks for leaks at its exit.
#[test]
fn the_program_is_the_person_who_ran_sudo() {
    let Some(person) = Person::who_ran_sudo() else {
        return skip(Need::Sudo, "it starts programs as the user who ran sudo");
    };
    let dir = Dir::new("person");
    let program = ["sh", "-c", SAYS_WHO];
    let (who, said, _) = printed(&mut dir.record(&[], &program));
    assert_eq!(who, is_said_of(&person, &person.home), "{said}");
    assert!(said.contains(&format!("\nthe program runs as {}, not as root. ", person.name)), "{said}");
    let (who, said, _) = printed(dir.record(&[], &program).env("HOME", "/elsewhere"));
    assert_eq!(who, is_said_of(&person, "/elsewhere"), "{said}");
    // A shell ends without its exit handlers, and the scan is one of them.
    let (_, said, _) = printed(&mut dir.record(&[], &["cat", "/dev/null"]));
    assert!(said.contains("agent (malloc)") && said.contains("leaked"), "{said}");
}

/// The person's program closes every descriptor that it finds, as a daemon does, and then
/// becomes another program. The agent works in that one too, though the kernel lets it
/// look at none of root's processes, and so not at memlive.
#[test]
fn the_program_that_it_becomes_is_recorded_too() {
    if Person::who_ran_sudo().is_none() {
        return skip(Need::Sudo, "it starts programs as the user who ran sudo");
    }
    let script = r#"import os; os.closerange(3, 65536); os.execl("/bin/cat", "cat", "/dev/null")"#;
    let dir = Dir::new("becomes");
    if !Command::new("python3").args(["-c", ""]).status().is_ok_and(|s| s.success()) {
        return skip(Need::Python3, "there is no python3 here");
    }
    let (_, said, status) = printed(&mut dir.record(&[], &["python3", "-c", script]));
    let of_the_first = said.lines().find(|l| l.contains("when it executed cat")).expect(&said);
    assert!(status == Some(0) && of_the_first.trim_start().starts_with("before that: "), "{said}");
}

/// With `--as-root` the program is root, as memlive is, and finds what sudo says. So is
/// one of somebody who logged in as root.
#[test]
fn a_program_can_be_root() {
    if Person::who_ran_sudo().is_none() {
        return skip(Need::Sudo, "it starts programs as root for the user who ran sudo");
    }
    let dir = Dir::new("root");
    let program = ["sh", "-c", SAYS_WHO];
    let groups: Vec<u32> = root_has("Groups").split_whitespace().map(|g| g.parse().unwrap()).collect();
    let account = ["HOME", "USER", "SHELL"].map(|name| std::env::var(name).unwrap_or_default());
    let root = |by_sudo| said(0, 0, &groups, account.each_ref().map(String::as_str), by_sudo);
    let (who, said, _) = printed(&mut dir.record(&["--as-root"], &program));
    assert_eq!(who, root(true), "{said}");
    assert!(!said.contains("the program runs as"), "{said}");
    // The recording above is the person's, who has nothing to do with the next one.
    let dir = Dir::new("login");
    let mut cmd = dir.record(&[], &program);
    for name in std::env::vars_os().map(|(name, _)| name).filter(|n| n.to_string_lossy().starts_with("SUDO_")) {
        cmd.env_remove(name);
    }
    let (who, said, _) = printed(&mut cmd);
    assert_eq!(who, root(false), "{said}");
}

/// A user whom the user database does not have runs the program all the same, as in a
/// container. If the environment does not say who it was, the program does not run: it
/// would be root, and nobody asked for that.
#[test]
fn a_person_whom_nobody_knows() {
    if !is_root() {
        return skip(Need::Root, "it starts programs as another user");
    }
    let dir = Dir::new("unknown");
    let from = |uid: &str| {
        let mut cmd = dir.record(&[], &["sh", "-c", SAYS_WHO]);
        for name in TOLD {
            cmd.env_remove(name);
        }
        cmd.envs([("SUDO_UID", uid), ("SUDO_GID", "54322"), ("SUDO_USER", "someone")]);
        cmd.envs([("HOME", "/root"), ("USER", "root"), ("LOGNAME", "root")]).env_remove("SHELL");
        printed(&mut cmd)
    };
    let (who, said, _) = from("54321");
    assert_eq!(who, self::said(54321, 54322, &[54322], ["/", "someone", "/bin/sh"], false), "{said}");
    let (who, said, status) = from("-1");
    assert!(who.is_empty() && status == Some(125), "{who}{said}");
    assert!(said.contains("cannot make sense of the variable SUDO_UID"), "{said}");
}

/// A program that only root may execute does not run as the person, and memlive says
/// what to do.
#[test]
fn a_program_that_is_only_for_root() {
    let Some(person) = Person::who_ran_sudo() else {
        return skip(Need::Sudo, "it starts programs as the user who ran sudo");
    };
    let dir = Dir::new("only-root");
    let program = dir.file("only-root");
    std::fs::write(&program, "#!/bin/sh\nexit 3\n").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (_, said, status) = printed(&mut dir.record(&[], &[&program]));
    let why = format!(
        "only-root: Permission denied. memlive runs programs as {}, not as root. To run this one as root, use \
         --as-root\n",
        person.name
    );
    assert!(status == Some(126) && said.ends_with(&why), "{status:?}: {said}");
    let (_, said, status) = printed(&mut dir.record(&["--as-root"], &[&program]));
    assert_eq!(status, Some(3), "{said}");
    // One that is nowhere is not there for root either.
    let (_, said, status) = printed(&mut dir.record(&[], &["no-such-program"]));
    assert!(status == Some(127) && said.ends_with("no-such-program: command not found\n"), "{status:?}: {said}");
}

/// Without root there is none to keep.
#[test]
fn as_root_needs_root() {
    if is_root() {
        return skip(Need::User, "it asks for root without root");
    }
    let dir = Dir::new("needs-root");
    let (who, said, status) = printed(&mut dir.record(&["--as-root"], &["id"]));
    assert!(who.is_empty() && status == Some(125), "{who}{said}");
    let why = "memlive cannot run the program as root, because memlive itself does not run as root. Use sudo, or \
               leave out --as-root";
    assert!(said.contains(why), "{said}");
}

/// sudo gives the terminal that it makes for memlive to root. The program can open it by
/// a path all the same, as it could without memlive, and it is root's again at the end.
#[test]
fn the_terminal_is_the_persons_while_the_program_runs() {
    let Some(person) = Person::who_ran_sudo() else {
        return skip(Need::Sudo, "it starts programs as the user who ran sudo");
    };
    let dir = Dir::new("terminal");
    let script = r#"echo by its path >/dev/stderr; stat -L -c 'owned by %u' /proc/self/fd/0"#;
    let mut cmd = dir.record(&["--no-leak-scan"], &["sh", "-c", script]);
    // SAFETY: only system calls between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut memlive = Terminal::start(&mut cmd, (200, 50), Duration::from_secs(60));
    let mut name = [0; 128];
    // SAFETY: writes the name of the terminal's other end into `name`, of the length given.
    let named = unsafe { libc::ptsname_r(memlive.terminal.as_raw_fd(), name.as_mut_ptr().cast(), name.len()) };
    assert_eq!(named, 0);
    let path = std::ffi::CStr::from_bytes_until_nul(&name).unwrap().to_str().unwrap();
    let owner = || std::fs::metadata(path).unwrap().uid();
    assert!([0, person.uid].contains(&owner()));
    memlive.ends();
    let said = String::from_utf8_lossy(&memlive.written).into_owned();
    assert!(said.contains(&format!("by its path\r\nowned by {}\r\n", person.uid)), "{said}");
    assert_eq!(owner(), 0, "the terminal is not root's again");
}

/// Serve, killed when dropped, and the program with it.
struct Serve(Child);

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Root's serve shows a viewer the program that runs as the person, from its start to
/// its end. It must not take the change of the program's user, which memlive made itself
/// before the program ran, for that of a program that became another user.
#[test]
fn serve_shows_the_program_of_the_person() {
    if Person::who_ran_sudo().is_none() {
        return skip(Need::Sudo, "it starts programs as the user who ran sudo");
    }
    let dir = Dir::new("serve");
    let socket = dir.file("serve.sock");
    let mut cmd = Command::new(MEMLIVE);
    cmd.arg("serve").arg("--socket").arg(&socket).args(["--", "sh", "-c", "sleep 1.5; exit 3"]);
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    let mut serve = Serve(cmd.spawn().expect("starting memlive serve"));
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut viewer = loop {
        if let Ok(viewer) = UnixStream::connect(&socket) {
            break viewer;
        }
        assert!(Instant::now() < deadline, "serve never listened");
        std::thread::sleep(Duration::from_millis(20));
    };
    viewer.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    wire::write_frame(&mut viewer, &wire::go_ahead()).unwrap();
    let mut warnings = Vec::new();
    let end: ExitInfo = 'read: loop {
        match wire::read_frame::<ToViewer>(&mut viewer).unwrap_or_else(|e| panic!("{e}: {warnings:?}")) {
            ToViewer::Warning { text, .. } => warnings.push(text),
            ToViewer::Events { events, .. } => {
                for event in events {
                    match event.body {
                        Body::Exit(info) => break 'read info,
                        Body::Warning { text, .. } => warnings.push(text.to_string()),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    };
    assert_eq!(end.code, Some(3), "{warnings:?}");
    assert!(!warnings.iter().any(|w| w.contains("another user")), "{warnings:?}");
    drop(viewer);
    let mut said = String::new();
    serve.0.stderr.take().unwrap().read_to_string(&mut said).unwrap();
    assert!(said.starts_with("the program runs as "), "{said}");
}
