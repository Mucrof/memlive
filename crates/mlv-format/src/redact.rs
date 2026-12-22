//! A recording as it may be shown to others: without what its strings say of
//! the person who made it.
//!
//! A command line can carry a token or a password, a path names the user
//! whose home directory it is in, and a label says what its writer had in
//! mind. Recordings end up in bug reports, and so does what is exported from
//! them.
//!
//! # What goes
//!
//! - Of the command line, everything after the program's name.
//! - Home directories: `/home/NAME`, wherever it lies in a path (`/var/home`,
//!   `/srv/home`), `/root`, `/Users/NAME`, and the one of whoever runs
//!   memlive, also through sudo, become `~`, in every string. Where a path
//!   ends in a text is a guess, so of a name that holds a space the part
//!   after it stays; not of one's own, which is known whole.
//! - Labels of marks and of memory contents kept, which become `mark`. Those
//!   memlive numbers itself (`mark 2`) stay.
//! - Memory contents, and the summary the recorder made, which a reader makes
//!   again from the events.
//! - The name of the machine's boot, which its logs have too.
//!
//! Everything else stays, since a recording says nothing without it: the
//! times, the kernel, the process id, and the names of programs, threads,
//! functions, files, and the program's own pools.
//!
//! # Where
//!
//! A [`Reader`](crate::Reader) does it as it reads (see
//! [`Reader::redacted`](crate::Reader::redacted)), so that nothing that is
//! made of a recording, a report as well as the recording written anew, can
//! leave it out. Chunks are decoded through `crate::budget`, which shows every
//! string to [`Redaction::text`] with the name of its field: a string that the
//! format gains later is redacted without being listed here.

use std::borrow::Cow;

use crate::file::Header;
use crate::output;

/// What stands for a label.
const LABEL: &str = "mark";

/// Directories whose entries are home directories.
const HOMES: [&str; 2] = ["/home/", "/Users/"];

/// The home directory of root.
const ROOT: &str = "/root";

/// How a recording is redacted.
#[derive(Clone, Debug)]
pub(crate) struct Redaction {
    /// The home directory of whoever runs memlive, and of the user behind
    /// sudo: by the name it was given, and by the one the kernel has for it
    /// if links lead there. One inside another comes first.
    own: Vec<String>,
}

impl Redaction {
    pub(crate) fn new() -> Redaction {
        // Through sudo, the environment names root's.
        let user = output::invoking_user().and_then(|(uid, _)| output::home_of(uid));
        Redaction::of_homes(std::env::var("HOME").ok().into_iter().chain(user))
    }

    fn of_homes(homes: impl IntoIterator<Item = String>) -> Redaction {
        let real = |home: &String| std::fs::canonicalize(home).ok()?.into_os_string().into_string().ok();
        let names = homes.into_iter().flat_map(|home| [real(&home), Some(home)]).flatten();
        let mut own: Vec<String> = names.map(|h| h.trim_end_matches('/').to_string()).collect();
        own.sort_by(|a, b| b.cmp(a));
        own.dedup();
        // Where all homes are is nobody's: the name that follows is to go. And
        // root's names nobody inside another path.
        let homes_of_all = |h: &str| HOMES.iter().any(|all| h.ends_with(all.trim_end_matches('/')));
        own.retain(|h| h.starts_with('/') && h != ROOT && !homes_of_all(h));
        Redaction { own }
    }

    /// The facts about a session. Every field is named, so that one added
    /// must be thought of here.
    pub(crate) fn header(&self, h: &Header) -> Header {
        let Header {
            version,
            origin,
            created_unix_ms,
            monotonic_at_creation_ns,
            host,
            target_pid,
            target_name,
            target_cmdline,
            launched,
            residency,
            parent_pid,
            filter,
        } = h;
        let text = |s: &String| self.text(s, None).into_owned();
        Header {
            version: *version,
            origin: crate::Origin { collection: text(&origin.collection), boot: String::new(), ..origin.clone() },
            created_unix_ms: *created_unix_ms,
            monotonic_at_creation_ns: *monotonic_at_creation_ns,
            host: text(host),
            target_pid: *target_pid,
            target_name: text(target_name),
            // A program's name that holds a space is cut there too: what
            // follows cannot be told from an argument. Its home directory goes
            // first, whose name may hold one.
            target_cmdline: text(target_cmdline).split_whitespace().next().unwrap_or_default().into(),
            launched: *launched,
            residency: text(residency),
            parent_pid: *parent_pid,
            filter: filter.as_ref().map(text),
        }
    }

    /// A string of the recording, the value of `field` if it is known: what
    /// is left of it. Borrowed when nothing goes.
    pub(crate) fn text<'a>(&self, text: &'a str, field: Option<&'static str>) -> Cow<'a, str> {
        if field == Some("label") {
            return if is_numbered(text) { Cow::Borrowed(text) } else { Cow::Borrowed(LABEL) };
        }
        let mut text = Cow::Borrowed(text);
        for home in &self.own {
            if let Some(left) = without(home, &text) {
                text = Cow::Owned(left);
            }
        }
        if !HOMES.into_iter().chain([ROOT]).any(|home| text.contains(home)) {
            return text;
        }
        let mut out = String::with_capacity(text.len());
        let mut rest = &*text;
        while !rest.is_empty() {
            let end = rest.find(ends_path).unwrap_or(rest.len());
            let (path, after) = rest.split_at(end);
            match home_in(path) {
                Some(home) => {
                    out.push('~');
                    out.push_str(&path[home..]);
                }
                None => out.push_str(path),
            }
            let separator = after.chars().next().map_or(0, char::len_utf8);
            out.push_str(&after[..separator]);
            rest = &after[separator..];
        }
        Cow::Owned(out)
    }
}

/// Whether `label` is one memlive gave: `mark` and a number.
fn is_numbered(label: &str) -> bool {
    label.strip_prefix("mark ").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether a path in a text ends before `c`: several follow each other in a
/// list, in quotes or in a message.
fn ends_path(c: char) -> bool {
    c.is_whitespace() || c.is_control() || "\"'`:,;=()<>[]{}|".contains(c)
}

/// `text` with `~` for the directory `home` wherever a path leads into it,
/// and for what that path has before it; `None` if none does. It is looked for
/// as a whole: its name may hold what ends any other path.
fn without(home: &str, text: &str) -> Option<String> {
    let mut out = String::new();
    let (mut rest, mut from) = (text, 0);
    while let Some(at) = rest[from..].find(home).map(|n| from + n) {
        let after = &rest[at + home.len()..];
        if after.starts_with(|c: char| c != '/' && !ends_path(c)) {
            // Another directory, whose name begins as this one's.
            from = at + 1;
            continue;
        }
        match rest[..at].char_indices().rfind(|&(_, c)| ends_path(c)) {
            Some((end, c)) => {
                out.push_str(&rest[..end + c.len_utf8()]);
                out.push('~');
            }
            None if out.is_empty() => out.push('~'),
            // The same path again: it began with one.
            None => {}
        }
        (rest, from) = (after, 0);
    }
    (!out.is_empty()).then(|| out + rest)
}

/// How much of the start of `path` is a home directory, if any of it is. The
/// last one in it counts: nothing before it stays either.
fn home_in(path: &str) -> Option<usize> {
    // Up to the end of the name after `at`.
    let name_ends = |at: usize| path[at..].find('/').map_or(path.len(), |n| at + n);
    let named = HOMES.iter().filter_map(|h| path.rfind(h).map(|at| name_ends(at + h.len()))).max();
    let root = path.strip_prefix(ROOT).filter(|rest| rest.is_empty() || rest.starts_with('/')).map(|_| ROOT.len());
    named.into_iter().chain(root).max()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn left(text: &str) -> String {
        Redaction::of_homes(Some("/data/people/ann/".into())).text(text, None).into_owned()
    }

    #[test]
    fn home_directories_become_a_tilde() {
        assert_eq!(left("/home/ann/src/a.c"), "~/src/a.c");
        assert_eq!(left("/home/ann"), "~");
        assert_eq!(left("/root/.cache/x.so"), "~/.cache/x.so");
        assert_eq!(left("/var/home/ann/x"), "~/x");
        assert_eq!(left("/Users/ann/x"), "~/x");
        assert_eq!(left("/data/people/ann/x"), "~/x", "that of whoever runs memlive");
        assert_eq!(left("/data/people/anna/x"), "/data/people/anna/x", "another directory");
        assert_eq!(left("/home/ann/b/home/eve/x"), "~/x", "no other home stays behind");
        assert_eq!(left("/home/"), "~");
    }

    /// Wherever it stands: after a colon, in quotes, in a list, in a name
    /// that is no path by itself.
    #[test]
    fn home_directories_go_from_within_a_text() {
        assert_eq!(left("[anon:/home/ann/x]"), "[anon:~/x]");
        assert_eq!(left("cannot open \"/home/ann/x y\", nor '/root/z'"), "cannot open \"~/x y\", nor '~/z'");
        assert_eq!(left("/home/ann/a.so:/home/ann/b.so (deleted)"), "~/a.so:~/b.so (deleted)");
        assert_eq!(left("../home/ann/x"), "~/x");
        assert_eq!(left("--prefix=/home/ann"), "--prefix=~");
    }

    /// One's own is known, and goes whole whatever its name holds.
    #[test]
    fn ones_own_home_directory_goes_whole() {
        let left = |home: &str, text: &str| Redaction::of_homes(Some(home.into())).text(text, None).into_owned();
        let ann = "/data/people/Ann Smith";
        assert_eq!(left(ann, "/data/people/Ann Smith/x y/z"), "~/x y/z");
        assert_eq!(left(ann, "no '/data/people/Ann Smith/a' in /data/people/Ann Smith: gone"), "no '~/a' in ~: gone");
        assert_eq!(left(ann, "/mnt/data/people/Ann Smith/old/data/people/Ann Smith/x"), "~/x", "nothing before it");
        assert_eq!(left(ann, "/data/people/Ann Smithson/x"), "/data/people/Ann Smithson/x", "another directory");
        assert_eq!(left("/srv/Smith, Ann (ops)/", "[/srv/Smith, Ann (ops)]"), "[~]");
        assert_eq!(left("/home/Ann Smith", "/home/Ann Smith/x:/home/eve/y"), "~/x:~/y");
        assert_eq!(left("/srv/home", "/srv/home/eve/x"), "~/x", "the directory of all homes is nobody's");
        assert_eq!(left("/root", "/root/x:/usr/share/root/y"), "~/x:/usr/share/root/y");
    }

    /// Through sudo there are two, and one may lie in the other.
    #[test]
    fn the_home_directory_of_the_user_behind_sudo_goes_too() {
        let redaction = Redaction::of_homes(["/data".into(), "/data/people/ann".into()]);
        assert_eq!(redaction.text("/data/people/ann/x:/data/y", None), "~/x:~/y");
    }

    /// The kernel names a file by where the links on the way to it lead.
    #[test]
    fn a_home_directory_behind_a_link_goes_by_either_name() {
        let dir = std::env::temp_dir().join(format!("memlive-test-{}-homes", std::process::id()));
        std::fs::create_dir_all(dir.join("volume/ann")).unwrap();
        std::os::unix::fs::symlink(dir.join("volume/ann"), dir.join("link")).unwrap();
        let redaction = Redaction::of_homes(Some(dir.join("link").display().to_string()));
        for name in ["link/x", "volume/ann/x"] {
            assert_eq!(redaction.text(&dir.join(name).display().to_string(), None), "~/x");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_names_nobody_stays() {
        let names = [
            "/usr/lib/libc.so.6",
            "std::vec::Vec<T>::push",
            "/rootfs/x",
            "/usr/share/root/x",
            "homes",
            "/dev/shm/x: /home is a directory",
            "",
        ];
        for text in names {
            assert_eq!(left(text), text);
        }
    }

    #[test]
    fn labels_go_but_memlives_own() {
        let label = |text: &str| Redaction::of_homes(None).text(text, Some("label")).into_owned();
        assert_eq!(label("customer ACME, second try"), "mark");
        assert_eq!(label("mark 12"), "mark 12");
        assert_eq!(label("mark 12 of ACME"), "mark");
        assert_eq!(label("mark "), "mark");
        assert_eq!(label(""), "mark");
    }

    /// Of a command line the program's name stays, wherever it lies.
    #[test]
    fn arguments_go() {
        let header = |cmdline: &str| {
            let h = Header { target_cmdline: cmdline.into(), target_name: "server".into(), ..Header::default() };
            Redaction::of_homes(None).header(&h).target_cmdline
        };
        assert_eq!(header("/home/ann/server --token=secret -v"), "~/server");
        assert_eq!(header("./server"), "./server");
        assert_eq!(header("  server\t--token secret"), "server");
        assert_eq!(header(""), "");
        // A home directory whose name holds a space is no end of the name.
        let h = Header { target_cmdline: "/data/Ann Smith/server --token=secret".into(), ..Header::default() };
        assert_eq!(Redaction::of_homes(Some("/data/Ann Smith".into())).header(&h).target_cmdline, "~/server");
    }
}
