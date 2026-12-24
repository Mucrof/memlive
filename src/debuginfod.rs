//! Debug files from debuginfod servers (`--debuginfod`).
//!
//! A debuginfod server gives the debug file of a build ID. Distributions run
//! one for the programs and libraries they ship, and gdb asks it too. What it
//! is asked tells it which of them run here, so nothing is asked unless the
//! user says so to memlive: `DEBUGINFOD_URLS`, which distributions set for
//! everyone, says where to ask, not whether.
//!
//! memlive, which often runs as root, has no code that talks to a network.
//! `curl` asks, as the user memlive works for, and as nobody where root works
//! for itself. It takes HTTPS alone, wherever it is sent on to; plain HTTP only
//! from this machine itself. What it gets it writes into a file that memlive
//! opened for it, which the kernel keeps from growing beyond a limit. That file
//! is taken only if it is a debug file of the build ID asked for.
//!
//! The files are kept as debuginfod's own clients keep theirs, in the same
//! directory of the user's: what memlive fetched gdb need not, nor the other way
//! round.

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mlv_format::output::{as_owner, home_of};
use mlv_proc::elffile::ElfHeaders;
use mlv_proc::mapped::{MAX_FILE_BYTES, MappedFile};
use mlv_trace::fetch::{DebugFiles, Fetch, Outcome};

use crate::rewind::invoking_user;

/// The variable that says the same as the option.
const VARIABLE: &str = "MEMLIVE_DEBUGINFOD";

/// Files fetched at once. A server takes seconds to answer, however small the
/// file.
const AT_ONCE: usize = 4;

/// How many seconds a server may send less than 1000 bytes in each: one that has
/// the file in a package unpacks that first.
const PATIENCE: &str = "90";

/// How long to wait before asking a busy server once more.
const AGAIN_AFTER: Duration = Duration::from_millis(if cfg!(test) { 10 } else { 3000 });

/// How often a thread that waits for `curl` looks whether it has ended, or
/// memlive is ending.
const LOOK_EVERY: Duration = Duration::from_millis(50);

/// The user and the group called `nobody`, for whom curl runs where root works
/// for no one else.
const NOBODY: (u32, u32) = (65534, 65534);

/// How long the end of a session waits for the files on their way.
#[derive(Clone, Copy)]
pub(super) struct Awaited {
    /// Longest wait, from the end of the session on.
    pub(super) at_most: Duration,
    /// Set once the user does not want to wait.
    pub(super) enough: &'static AtomicBool,
}

/// Sets up where this process has debug files from: the user's cache, and
/// `servers`, if there are any to ask. `awaited` is for a command that ends with
/// the program, and whose file is to have the names.
pub(super) fn set_up(servers: Vec<String>, awaited: Option<Awaited>) -> Result<()> {
    let user = invoking_user();
    let fetched = cache_directory(user);
    let fetch = match &fetched {
        _ if servers.is_empty() => None,
        None => bail!("memlive does not know your home directory, so it has no place for downloaded debug files"),
        Some(cache) => Some(FETCHER.get_or_init(|| Fetcher::new(servers, cache.clone(), user, awaited)) as &dyn Fetch),
    };
    DebugFiles { fetched, fetch }.set_for_process();
    Ok(())
}

/// Ends what is on its way, as memlive ends: before the collectors stop, whose
/// events would go on until it has come.
pub(super) fn stop() {
    if let Some(fetcher) = FETCHER.get() {
        fetcher.stop();
    }
}

/// Goes on for the next session in this process, after the [`stop`] that ended the last.
pub(super) fn resume() {
    if let Some(fetcher) = FETCHER.get() {
        fetcher.resume();
    }
}

static FETCHER: OnceLock<Fetcher> = OnceLock::new();

/// The servers to ask; none unless the user said so, by the option, whose value
/// is empty where it has none, or else by the variable.
pub(super) fn servers(option: Option<&str>) -> Result<Vec<String>> {
    let variable = std::env::var(VARIABLE).unwrap_or_default();
    let (urls, by) = match (option, variable.trim()) {
        (Some(urls), _) => (urls.trim(), "--debuginfod"),
        (None, "" | "0") => return Ok(Vec::new()),
        (None, "1") => ("", VARIABLE),
        (None, urls) => (urls, VARIABLE),
    };
    let servers = if urls.is_empty() { known_servers() } else { named(urls).context(by)? };
    if servers.is_empty() {
        bail!(
            "{by}: memlive does not know which server to ask. There is none with HTTPS in DEBUGINFOD_URLS or \
             /etc/debuginfod. Give one, for example --debuginfod=https://debuginfod.elfutils.org"
        );
    }
    if !has_curl() {
        bail!("{by}: memlive needs curl to download debug files, but curl is not installed");
    }
    Ok(servers)
}

/// The servers of `urls`, separated by blanks or commas.
fn named(urls: &str) -> Result<Vec<String>> {
    let each = urls.split(|c: char| c.is_whitespace() || c == ',').filter(|url| !url.is_empty());
    each.map(|url| match is_safe(url) {
        true => Ok(url.trim_end_matches('/').to_string()),
        false => bail!(
            "{url} is not a server that memlive can use. Write https://HOST (http:// only works for this \
                        machine)"
        ),
    })
    .collect()
}

/// The servers the system names, for all who ask: those of `DEBUGINFOD_URLS`,
/// or of the files it is set from, as sudo keeps the variable from memlive.
/// Those that speak no HTTPS are left out.
pub(super) fn known_servers() -> Vec<String> {
    let mut text = std::env::var("DEBUGINFOD_URLS").unwrap_or_default();
    if text.trim().is_empty() {
        let files = std::fs::read_dir("/etc/debuginfod").into_iter().flatten().flatten().map(|e| e.path());
        let mut files: Vec<PathBuf> = files.filter(|p| p.extension().is_some_and(|e| e == "urls")).collect();
        files.sort();
        text = files.iter().filter_map(|p| std::fs::read_to_string(p).ok()).collect::<Vec<_>>().join(" ");
    }
    safe_ones(&text)
}

/// Those URLs of `text` that can be asked; it may hold other words.
fn safe_ones(text: &str) -> Vec<String> {
    text.split_whitespace().filter(|url| is_safe(url)).map(|url| url.trim_end_matches('/').to_string()).collect()
}

/// Whether nobody on the way reads or changes what is asked and answered at
/// `url`: it is HTTPS, or leads to this machine. One with a password in it is
/// not taken: curl's arguments are there for all to see.
fn is_safe(url: &str) -> bool {
    let Some((protocol, _)) = url.split_once("://") else { return false };
    let host = host(url);
    let port = host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()));
    let local = matches!(port.map_or(host, |(name, _)| name), "localhost" | "127.0.0.1" | "[::1]");
    !host.is_empty() && !host.contains('@') && (protocol == "https" || (protocol == "http" && local))
}

/// The part of `url` that names the server.
fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split('/').next().unwrap_or(rest)
}

fn has_curl() -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let is_program = |p: PathBuf| p.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
    std::env::split_paths(&path).any(|dir| is_program(dir.join("curl")))
}

/// Where debuginfod's clients keep the files of the user memlive works for.
fn cache_directory(user: Option<(u32, u32)>) -> Option<PathBuf> {
    let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(dir) = var("DEBUGINFOD_CACHE_PATH") {
        return Some(dir);
    }
    // Under sudo, the variables are root's, if they are there at all.
    let (home, caches) = match user {
        Some((uid, _)) => (PathBuf::from(home_of(uid)?), None),
        None => (var("HOME")?, var("XDG_CACHE_HOME")),
    };
    // Where the clients of old kept them, which newer ones go on using.
    let old = home.join(".debuginfod_client_cache");
    let new = || caches.unwrap_or_else(|| home.join(".cache")).join("debuginfod_client");
    Some(if old.is_dir() { old } else { new() })
}

/// What is asked for, and what came.
#[derive(Default)]
struct Asked {
    /// By build ID; nothing for what is on its way.
    outcomes: HashMap<Vec<u8>, Option<Outcome>>,
    queue: VecDeque<Vec<u8>>,
    threads: usize,
    stopping: bool,
}

struct Fetcher {
    servers: Vec<String>,
    /// Their hosts, for people.
    from: String,
    cache: PathBuf,
    /// Whose the cache is, under root.
    owner: Option<(u32, u32)>,
    awaited: Option<Awaited>,
    /// When the wait at the end of a session began.
    waiting_since: OnceLock<Instant>,
    asked: Mutex<Asked>,
}

impl Fetch for Fetcher {
    fn ask(&'static self, id: &[u8]) {
        let mut asked = self.lock();
        if asked.stopping || asked.outcomes.contains_key(id) {
            return;
        }
        asked.outcomes.insert(id.to_vec(), None);
        asked.queue.push_back(id.to_vec());
        if asked.threads < AT_ONCE {
            match thread::Builder::new().name("mlv-fetch".into()).spawn(|| self.work()) {
                Ok(_) => asked.threads += 1,
                Err(e) if asked.threads == 0 => {
                    asked.queue.clear();
                    asked.outcomes.insert(
                        id.to_vec(),
                        Some(Outcome::Failed(format!(
                            "cannot start a thread to \
                                                                                     download it: {e}"
                        ))),
                    );
                }
                // Those that run take it.
                Err(_) => {}
            }
        }
    }

    fn outcome(&self, id: &[u8]) -> Option<Outcome> {
        self.lock().outcomes.get(id).cloned().flatten()
    }

    fn goes_on(&self) -> bool {
        if self.lock().stopping {
            return false;
        }
        let Some(awaited) = self.awaited else { return true };
        let enough = || awaited.enough.load(Ordering::Relaxed);
        let since = self.waiting_since.get_or_init(|| {
            if !enough() {
                say!("downloading debug files from {} (press Ctrl-C to continue without them)", self.from);
            }
            Instant::now()
        });
        !enough() && since.elapsed() < awaited.at_most
    }
}

impl Fetcher {
    fn new(servers: Vec<String>, cache: PathBuf, owner: Option<(u32, u32)>, awaited: Option<Awaited>) -> Fetcher {
        let from = servers.iter().map(|url| host(url)).collect::<Vec<_>>().join(" or ");
        Fetcher { servers, from, cache, owner, awaited, waiting_since: OnceLock::new(), asked: Mutex::default() }
    }

    fn lock(&self) -> MutexGuard<'_, Asked> {
        self.asked.lock().unwrap_or_else(|broken| broken.into_inner())
    }

    /// Fetches what is asked for until there is nothing more.
    fn work(&self) {
        loop {
            let mut asked = self.lock();
            let Some(id) = asked.queue.pop_front().filter(|_| !asked.stopping) else {
                asked.threads -= 1;
                return;
            };
            drop(asked);
            let outcome = self.fetch(&id);
            let mut asked = self.lock();
            if !asked.stopping {
                asked.outcomes.insert(id, Some(outcome));
            }
        }
    }

    fn stop(&self) {
        self.lock().stopping = true;
        // Its threads end curl, and take away what it wrote.
        let until = Instant::now() + Duration::from_secs(1);
        while self.lock().threads > 0 && Instant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// What the last session was still waiting for is asked for anew, and so is what
    /// failed.
    fn resume(&self) {
        let mut asked = self.lock();
        asked.stopping = false;
        asked.queue.clear();
        asked.outcomes.retain(|_, outcome| matches!(outcome, Some(Outcome::Here | Outcome::None)));
    }

    /// Asks the servers in turn for the debug file of build ID `id`.
    fn fetch(&self, id: &[u8]) -> Outcome {
        let name: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let dir = self.cache.join(&name);
        let mut failed = None;
        for server in &self.servers {
            match self.fetch_from(server, &name, id, &dir) {
                Ok(true) => return Outcome::Here,
                Ok(false) => {}
                Err(e) => drop(failed.get_or_insert(format!("{e:#}"))),
            }
        }
        // Nothing to keep there after all.
        let _ = as_owner(self.owner, || std::fs::remove_dir(&dir));
        failed.map_or(Outcome::None, Outcome::Failed)
    }

    /// Whether `server` had the file, which is then in `dir`.
    fn fetch_from(&self, server: &str, name: &str, id: &[u8], dir: &Path) -> Result<bool> {
        let url = format!("{server}/buildid/{name}/debuginfo");
        let part = Part::new(dir, self.owner).with_context(|| format!("cannot write to {}", dir.display()))?;
        for attempt in 1.. {
            match self.curl(&url, &part.file)? {
                Got::All => break,
                Got::NotThere => return Ok(false),
                Got::Busy(_) if attempt == 1 && !self.sleep(AGAIN_AFTER) => {}
                Got::Busy(why) | Got::Nothing(why) => bail!(why),
            }
        }
        let file = MappedFile::of(part.file.try_clone()?)?;
        let is_it = ElfHeaders::read(&file).is_some_and(|h| h.build_id() == Some(id));
        if !is_it {
            bail!("debuginfod sent a different file");
        }
        part.keep(&dir.join("debuginfo")).with_context(|| format!("cannot save it in {}", dir.display()))?;
        Ok(true)
    }

    /// Sleeps, unless memlive ends meanwhile, which it says.
    fn sleep(&self, time: Duration) -> bool {
        let until = Instant::now() + time;
        while Instant::now() < until {
            if self.lock().stopping {
                return true;
            }
            thread::sleep(LOOK_EVERY);
        }
        false
    }

    /// Has curl write what is at `url` to `out`.
    fn curl(&self, url: &str, out: &File) -> Result<Got> {
        out.set_len(0)?;
        (&*out).seek(SeekFrom::Start(0))?;
        // It leaves as much free as it takes.
        let most = room_for(out).map_or(MAX_FILE_BYTES, |free| (free / 2).min(MAX_FILE_BYTES));
        let mut curl = Command::new("curl");
        // Nothing from a configuration file, which comes first.
        curl.args(["--disable", "--silent", "--show-error", "--fail", "--globoff"]);
        if url.starts_with("http:") {
            // This machine, which is not asked through another.
            curl.args(["--proto", "=http", "--noproxy", "localhost,127.0.0.1,::1,[::1]"]);
        } else {
            curl.args(["--proto", "=https"]);
        }
        curl.args(["--location", "--proto-redir", "=https", "--max-redirs", "5"]);
        curl.args(["--connect-timeout", "15", "--speed-limit", "1000", "--speed-time", PATIENCE]);
        curl.args(["--max-filesize", &most.to_string(), "--url", url]);
        curl.stdin(Stdio::null()).stdout(out.try_clone()?).stderr(Stdio::piped()).current_dir("/");
        curl.env_clear().envs(std::env::vars_os().filter(|(name, _)| name.to_str().is_some_and(is_for_curl)));
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            let (uid, gid) = self.owner.unwrap_or(NOBODY);
            curl.uid(uid).gid(gid);
        }
        // SAFETY: only calls that are safe between fork and exec, with valid
        // structures.
        unsafe {
            curl.pre_exec(move || {
                let limit = |most: u64| libc::rlimit { rlim_cur: most as _, rlim_max: most as _ };
                let set = |what, most| libc::setrlimit(what, &limit(most)) == 0;
                let ends_with_memlive = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == 0;
                match set(libc::RLIMIT_FSIZE, most) && set(libc::RLIMIT_CORE, 0) && ends_with_memlive {
                    true => Ok(()),
                    false => Err(io::Error::last_os_error()),
                }
            });
        }
        let mut child = curl.spawn().context("cannot start curl")?;
        let status = self.status_of(&mut child)?;
        let mut said = String::new();
        if let Some(stderr) = child.stderr.take() {
            let _ = stderr.take(4096).read_to_string(&mut said);
        }
        // `curl: (22) The requested URL returned error: 404`, with more words in
        // older ones. Nothing else of what it says is passed on: it names servers
        // and proxies.
        let answer = said.rsplit_once("error: ").and_then(|(_, code)| code.split_whitespace().next());
        let answers = |code: &str| format!("debuginfod answered {code}");
        Ok(match (status.code(), answer.unwrap_or_default()) {
            (Some(0), _) => Got::All,
            (Some(22), "404") => Got::NotThere,
            (Some(22), code @ ("408" | "425" | "429" | "500" | "502" | "503" | "504")) => Got::Busy(answers(code)),
            (Some(22), code) => Got::Nothing(answers(code)),
            (Some(63), _) => Got::Nothing(too_large(most)),
            (Some(23), _) => Got::Nothing("memlive could not save it".into()),
            (Some(code), _) => Got::Nothing(format!("debuginfod {} (curl: {code})", trouble(code))),
            (None, _) if status.signal() == Some(libc::SIGXFSZ) => Got::Nothing(too_large(most)),
            (None, _) => Got::Nothing(format!("curl failed ({status})")),
        })
    }

    /// How `child` ended, once it has; memlive ends it as it ends itself.
    fn status_of(&self, child: &mut Child) -> Result<ExitStatus> {
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if self.lock().stopping {
                let _ = (child.kill(), child.wait());
                bail!("memlive ended");
            }
            thread::sleep(LOOK_EVERY);
        }
    }
}

/// Bytes that may still be written on the file system that holds `file`.
fn room_for(file: &File) -> Option<u64> {
    // SAFETY: statvfs is plain data, which the call fills.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: an open descriptor and an out-parameter of the right type.
    let told = unsafe { libc::fstatvfs(file.as_raw_fd(), &mut st) } == 0;
    told.then_some(st.f_bavail as u64 * st.f_frsize as u64)
}

/// What curl came back with.
enum Got {
    All,
    NotThere,
    /// A server that may have it in a moment.
    Busy(String),
    Nothing(String),
}

/// What keeps a server from giving a file, by the number that curl ends with.
fn trouble(code: i32) -> &'static str {
    match code {
        5..=7 => "cannot be reached",
        28 => "takes too long",
        1 | 47 => "redirects to an address that memlive does not use",
        35 | 51 | 58..=60 | 77 | 80 | 83 | 90 | 91 => "has no secure connection",
        _ => "closed the connection too early",
    }
}

fn too_large(most: u64) -> String {
    format!("it is larger than {}", mlv_core::units::format_size(most))
}

/// What of the environment is for curl: where programs are, the proxies to go
/// through, and whom to trust.
fn is_for_curl(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == "path" || name.ends_with("_proxy") || name.starts_with("ssl_cert_") || name == "curl_ca_bundle"
}

/// A file being written in the directory of the one it is to be, removed unless
/// it is kept.
struct Part {
    file: File,
    path: PathBuf,
    owner: Option<(u32, u32)>,
}

impl Part {
    fn new(dir: &Path, owner: Option<(u32, u32)>) -> io::Result<Part> {
        static NUMBER: AtomicU64 = AtomicU64::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("debuginfo.memlive-{}-{number}", std::process::id()));
        let file = as_owner(owner, || {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
            OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path)
        })?;
        Ok(Part { file, path, owner })
    }

    /// Gives it its name.
    fn keep(self, name: &Path) -> io::Result<()> {
        // As debuginfod's clients leave theirs.
        self.file.set_permissions(std::fs::Permissions::from_mode(0o400))?;
        as_owner(self.owner, || std::fs::rename(&self.path, name))
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        let _ = as_owner(self.owner, || std::fs::remove_file(&self.path));
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    use mlv_testkit::programs;

    use super::*;

    /// A server on this machine, which answers the requests in turn with what it
    /// is given, and the last of it again and again. What it was asked, line by
    /// line.
    struct Server {
        url: String,
        asked: &'static Mutex<Vec<Vec<String>>>,
    }

    impl Server {
        fn start(answers: Vec<Vec<u8>>) -> Server {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let asked: &'static Mutex<Vec<Vec<String>>> = Box::leak(Box::default());
            thread::spawn(move || {
                for (i, connection) in listener.incoming().enumerate() {
                    let mut connection = connection.unwrap();
                    let lines = BufReader::new(&connection).lines().map(|l| l.unwrap());
                    asked.lock().unwrap().push(lines.take_while(|l| !l.is_empty()).collect());
                    let _ = connection.write_all(&answers[i.min(answers.len() - 1)]);
                }
            });
            Server { url, asked }
        }

        fn requests(&self) -> Vec<String> {
            self.asked.lock().unwrap().iter().map(|lines| lines[0].clone()).collect()
        }
    }

    fn answer(status: &str, body: &[u8]) -> Vec<u8> {
        let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        [head.as_bytes(), body].concat()
    }

    /// Asks `server` for a debug file until it has answered for good, with a
    /// cache of the test's own, whose directory it gives too.
    fn fetch(name: &str, server: &Server, id: &[u8]) -> (Outcome, PathBuf) {
        let cache = std::env::temp_dir().join(format!("mlv-fetch-{name}-{}", std::process::id()));
        let servers = vec![server.url.clone()];
        let fetcher: &'static Fetcher = Box::leak(Box::new(Fetcher::new(servers, cache.clone(), None, None)));
        fetcher.ask(id);
        fetcher.ask(id);
        assert!(fetcher.goes_on());
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(outcome) = fetcher.outcome(id) {
                return (outcome, cache);
            }
            assert!(Instant::now() < until, "no answer");
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// A debug file, its build ID, and where that is in the cache.
    fn debug_file() -> Option<(Vec<u8>, Vec<u8>, String)> {
        let path = format!("{}.debug", programs::split_code_stripped()?);
        let file = MappedFile::of(File::open(&path).unwrap()).unwrap();
        let id = ElfHeaders::read(&file).unwrap().build_id().unwrap().to_vec();
        let hex = id.iter().map(|b| format!("{b:02x}")).collect();
        Some((std::fs::read(path).unwrap(), id, hex))
    }

    /// Says that the calling test does not run without curl.
    fn curl_is_missing() -> bool {
        let missing = !has_curl();
        if missing {
            mlv_testkit::skip(mlv_testkit::Need::Curl, "it fetches a debug file");
        }
        missing
    }

    /// What is asked for is the build ID, once, with nothing about the user or
    /// memlive; what comes is kept as debuginfod's clients keep it.
    #[test]
    fn a_debug_file_is_asked_for_by_its_build_id_alone() {
        let Some((file, id, hex)) = debug_file().filter(|_| !curl_is_missing()) else { return };
        let server = Server::start(vec![answer("200 OK", &file)]);
        let (outcome, cache) = fetch("comes", &server, &id);
        assert_eq!(outcome, Outcome::Here);
        let kept = cache.join(&hex).join("debuginfo");
        assert!(std::fs::read(&kept).unwrap() == file, "another file was kept");
        assert_eq!(kept.metadata().unwrap().permissions().mode() & 0o777, 0o400);
        assert_eq!(std::fs::read_dir(cache.join(&hex)).unwrap().count(), 1, "something was left beside it");
        let asked = server.asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 1, "{asked:?}");
        assert_eq!(asked[0][0], format!("GET /buildid/{hex}/debuginfo HTTP/1.1"));
        for line in &asked[0][1..] {
            let (name, value) = line.split_once(": ").unwrap();
            let plain = match name.to_ascii_lowercase().as_str() {
                "host" => server.url.ends_with(value),
                "user-agent" => value.starts_with("curl/"),
                "accept" => value == "*/*",
                _ => false,
            };
            assert!(plain, "sent too: {line}");
        }
        let _ = std::fs::remove_dir_all(cache);
    }

    /// Only the file of the build ID asked for is kept; a server without it is
    /// not the same as one that could not say, which is asked once more. What is
    /// said does not tell who was asked: it is recorded.
    #[test]
    fn what_a_server_answers_is_told_apart() {
        let Some((file, id, hex)) = debug_file().filter(|_| !curl_is_missing()) else { return };
        let whole = std::fs::read(programs::split_code().unwrap()).unwrap();
        let mut other = whole.clone();
        let at = other.windows(id.len()).position(|w| w == id).unwrap();
        other[at] ^= 1;
        let elsewhere = Server::start(vec![answer("200 OK", &file)]);
        let moved = format!("302 Found\r\nLocation: {}/buildid/{hex}/debuginfo", elsewhere.url);
        let failed = |why: &str| Err(why.to_string());
        let cases = [
            ("none", vec![answer("404 Not Found", b"")], Ok(Outcome::None), 1),
            ("busy", vec![answer("503 Service Unavailable", b""), answer("200 OK", &file)], Ok(Outcome::Here), 2),
            ("stays-busy", vec![answer("503 Service Unavailable", b"")], failed("503"), 2),
            ("another", vec![answer("200 OK", &other)], failed("a different file"), 1),
            ("text", vec![answer("200 OK", b"<html>log in first</html>")], failed("a different file"), 1),
            ("forbidden", vec![answer("403 Forbidden", b"")], failed("403"), 1),
            ("plain-http-elsewhere", vec![answer(&moved, b"")], failed("redirects"), 1),
        ];
        for (case, answers, wanted, requests) in cases {
            let server = Server::start(answers);
            let (outcome, cache) = fetch(case, &server, &id);
            match (&wanted, &outcome) {
                (Ok(wanted), _) => assert_eq!(&outcome, wanted, "{case}"),
                (Err(why), Outcome::Failed(said)) => {
                    assert!(said.contains(why) && !said.contains("127.0.0.1"), "{case}: {said}");
                }
                _ => panic!("{case}: {outcome:?}"),
            }
            assert_eq!(server.requests().len(), requests, "{case}");
            assert_eq!(cache.join(&hex).exists(), outcome == Outcome::Here, "{case}: something was left");
            let _ = std::fs::remove_dir_all(cache);
        }
        assert!(elsewhere.requests().is_empty(), "sent on to a server over plain HTTP");
        // Port 1, where nobody is.
        let nobody = Server { url: "http://127.0.0.1:1".into(), asked: elsewhere.asked };
        let (outcome, cache) = fetch("nobody", &nobody, &id);
        assert_eq!(outcome, Outcome::Failed("debuginfod cannot be reached (curl: 7)".into()));
        let _ = std::fs::remove_dir_all(cache);
    }

    /// Ending takes curl along, and what it had written.
    #[test]
    fn what_is_on_its_way_ends_with_memlive() {
        let Some((_, id, hex)) = debug_file().filter(|_| !curl_is_missing()) else { return };
        // It promises more than it sends, and says nothing further.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let cache = std::env::temp_dir().join(format!("mlv-fetch-ends-{}", std::process::id()));
        let fetcher: &'static Fetcher = Box::leak(Box::new(Fetcher::new(vec![url], cache.clone(), None, None)));
        fetcher.ask(&id);
        let (mut connection, _) = listener.accept().unwrap();
        connection.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nsome").unwrap();
        assert_eq!(std::fs::read_dir(cache.join(&hex)).unwrap().count(), 1);
        let began = Instant::now();
        fetcher.stop();
        assert!(began.elapsed() < Duration::from_secs(1), "{:?}", began.elapsed());
        assert_eq!((fetcher.goes_on(), fetcher.outcome(&id)), (false, None));
        assert!(!cache.join(&hex).exists(), "what had come was left");
        fetcher.ask(b"another");
        assert!(fetcher.lock().queue.is_empty(), "asked after the end");
        let _ = std::fs::remove_dir_all(cache);
    }

    /// The next session in this process asks again for what failed, and for what was on
    /// its way. The other answers hold.
    #[test]
    fn the_next_session_asks_again() {
        let cache = std::env::temp_dir().join(format!("mlv-fetch-next-{}", std::process::id()));
        let fetcher = Fetcher::new(Vec::new(), cache, None, None);
        let failed = Some(Outcome::Failed("debuginfod cannot be reached".into()));
        let outcomes =
            [("failed", failed), ("here", Some(Outcome::Here)), ("none", Some(Outcome::None)), ("sent", None)];
        fetcher.lock().outcomes = outcomes.map(|(id, outcome)| (id.into(), outcome)).into();
        fetcher.stop();
        fetcher.resume();
        assert!(fetcher.goes_on());
        let mut answered: Vec<Vec<u8>> = fetcher.lock().outcomes.keys().cloned().collect();
        answered.sort();
        assert_eq!(answered, [b"here", b"none"]);
    }

    /// The servers asked speak HTTPS, or are this machine.
    #[test]
    fn servers_are_asked_where_nobody_listens_in() {
        for url in [
            "https://debug.example",
            "https://debug.example:8002/path",
            "http://localhost:8002",
            "http://127.0.0.1:8002",
            "http://[::1]:8002",
            "http://localhost",
        ] {
            assert!(is_safe(url), "{url}");
        }
        for url in [
            "http://debug.example",
            "http://localhost.debug.example",
            "http://localhost@server",
            "http://127.0.0.1:80@server",
            "https://user:password@server",
            "https://",
            "https:///path",
            "file:///usr/lib/debug",
            "ftp://debug.example",
            "debug.example",
            "ima:enforcing",
        ] {
            assert!(!is_safe(url), "{url}");
        }
        assert_eq!(named("https://a.example/ ,https://b.example").unwrap(), ["https://a.example", "https://b.example"]);
        assert!(named("https://a.example http://b.example").unwrap_err().to_string().contains("http://b.example"));
        assert_eq!(safe_ones("ima:enforcing https://a.example/ http://b.example"), ["https://a.example"]);
    }
}
