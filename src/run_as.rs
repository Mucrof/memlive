//! As whom a program runs that memlive starts.
//!
//! memlive needs root to trace a program with eBPF, but the program does not. So with
//! `sudo memlive run -- PROGRAM` only memlive is root. The program runs as the person
//! who ran sudo: with their user, their group and all their other groups
//! ([`Identity`]), and with the environment that they have ([`Person::dress`]). doas
//! and pkexec are treated alike. `--as-root` keeps root for the program. Someone who
//! logged in as root is root, and so are the programs that they start.
//!
//! # The terminal
//!
//! sudo makes a terminal for each command, and gives it to the user as whom the command
//! runs. For memlive, that is root. The program has the terminal open, but it could not
//! open it again by a path such as /dev/stderr, as scripts do. So memlive lends it to
//! the person while the program runs ([`Lent`]).

use std::ffi::OsString;
use std::fs::File;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};
use mlv_format::output::{self, Account, invoking_user};
use mlv_proc::launch::{self, Identity};

/// What sudo, doas and pkexec say of the person in the environment. The program runs as
/// if none of them was there.
const TOLD: [&str; 8] =
    ["SUDO_COMMAND", "SUDO_GID", "SUDO_HOME", "SUDO_TTY", "SUDO_UID", "SUDO_USER", "DOAS_USER", "PKEXEC_UID"];

/// Who ran `sudo memlive …`.
#[derive(Clone, Debug)]
pub(super) struct Person {
    pub(super) identity: Identity,
    account: Account,
}

impl Person {
    /// As whom a program is to run that memlive starts. None: as whom memlive runs.
    pub(super) fn for_a_program(as_root: bool) -> Result<Option<Person>> {
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        match (root, as_root) {
            (false, true) => bail!(
                "memlive cannot run the program as root, because memlive itself does not run as root. Use sudo, or \
                 leave out --as-root"
            ),
            (false, false) | (true, true) => return Ok(None),
            (true, false) => {}
        }
        let Some((uid, gid)) = invoking_user() else {
            // Nobody became root through one of them, or it is not clear who.
            if let Some(name) = ["SUDO_UID", "PKEXEC_UID", "DOAS_USER"].into_iter().find(|n| is_set(n)) {
                bail!(
                    "memlive does not know as whom to run the program, because it cannot make sense of the variable \
                     {name}. To run the program as root, use --as-root"
                );
            }
            return Ok(None);
        };
        if uid == 0 {
            return Ok(None);
        }
        // A user whom the database does not have, as in a container.
        let unknown = || Account {
            name: std::env::var_os("SUDO_USER").unwrap_or_else(|| uid.to_string().into()),
            home: "/".into(),
            shell: "/bin/sh".into(),
        };
        let account = output::account(uid).unwrap_or_else(unknown);
        Ok(Some(Person { identity: Identity { uid, gid, groups: output::groups_of(uid, gid) }, account }))
    }

    /// Their name, as memlive prints it.
    fn name(&self) -> String {
        mlv_core::text::printable(&self.account.name.to_string_lossy()).into_owned()
    }

    /// What memlive says of a program that runs as them.
    pub(super) fn runs_it(&self) -> String {
        format!("the program runs as {}, not as root. To run it as root, use --as-root", self.name())
    }

    /// Gives `cmd` the environment that the person has. sudo replaced a few variables
    /// with root's. Whatever else is in one of them was put there on purpose.
    pub(super) fn dress(&self, cmd: &mut Command) {
        let root = output::account(0);
        let theirs = |of: fn(&Account) -> &OsString| (root.as_ref().map(of), of(&self.account));
        for (name, (roots, theirs)) in [
            ("HOME", theirs(|a| &a.home)),
            ("SHELL", theirs(|a| &a.shell)),
            ("USER", theirs(|a| &a.name)),
            ("LOGNAME", theirs(|a| &a.name)),
        ] {
            if std::env::var_os(name).is_none_or(|now| Some(&now) == roots) {
                cmd.env(name, theirs);
            }
        }
        for name in TOLD {
            cmd.env_remove(name);
        }
    }
}

fn is_set(name: &str) -> bool {
    std::env::var_os(name).is_some()
}

/// The file of `program`, which `person` must be able to execute, or memlive's own
/// user without one.
pub(super) fn resolve(program: &OsString, person: Option<&Person>) -> Result<PathBuf> {
    let Some(person) = person else { return Ok(launch::resolve(program)?) };
    let ids = (person.identity.uid, person.identity.gid);
    let found = output::as_owner(Some(ids), || Ok(launch::resolve(program)))
        .with_context(|| format!("memlive could not become the user {}", person.name()))?;
    Ok(found.map_err(|e| match launch::resolve(program) {
        // Only root may.
        Ok(_) => e.and_say(&format!(
            "memlive runs programs as {}, not as root. To run this one as root, use --as-root",
            person.name()
        )),
        Err(_) => e,
    })?)
}

/// A terminal of root's that belongs to the person for as long as this lives (see the
/// module's documentation).
pub(super) struct Lent(File);

impl Lent {
    /// Lends the terminal that memlive runs in to `person`, if it is root's and among
    /// the descriptors that the program gets. One of theirs stays as it is.
    pub(super) fn to(person: &Person) -> Option<Lent> {
        // Only of its own terminal does a process learn the session.
        // SAFETY: a plain system call.
        let own = (0..=2).find(|&fd| unsafe { libc::tcgetsid(fd) } >= 0)?;
        // SAFETY: just seen to be open, and nothing in memlive closes it meanwhile.
        let terminal = File::from(unsafe { BorrowedFd::borrow_raw(own) }.try_clone_to_owned().ok()?);
        if terminal.metadata().ok()?.uid() != 0 {
            return None;
        }
        std::os::unix::fs::fchown(&terminal, Some(person.identity.uid), None).ok()?;
        Some(Lent(terminal))
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        let _ = std::os::unix::fs::fchown(&self.0, Some(0), None);
    }
}
