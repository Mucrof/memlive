//! An event opened on each processor, for a kernel that runs a program only
//! where the event it is attached by is open.
//!
//! aya opens a tracepoint's event on the first processor, and the kernel runs
//! the program on whichever processor passes the tracepoint. Some builds of
//! Linux 7.0 do not for one kind (Ubuntu's 7.0.0-44, while its 7.0.0-48
//! does): the entry of a system call whose record holds the text that an
//! argument points to. The program then runs only on a processor that has the
//! event open, and nothing counts the runs left out.
//!
//! Of the calls memlive traces, this is `shmdt`: the kernel takes the address
//! it is given for that of a text. A detach whose entry is not seen is told at
//! its return, and nobody knows that it is in progress: a comparison with
//! /proc meanwhile counts as drift what it has unmapped.
//!
//! So the event is opened on the other processors too. It needs no program
//! there: the one attached then runs.

use std::os::fd::OwnedFd;

use anyhow::{Context, Result, anyhow};

use crate::inherit::{self, PerfEventAttr, Whose};
use crate::tracefs;

/// Opens the event of tracepoint `category`:`name` on every processor but the
/// first, if its record holds a text. The program attached to it runs on all
/// of them while what this gives is kept.
pub(crate) fn open(category: &str, name: &str) -> Result<Vec<OwnedFd>> {
    let Some(format) = tracefs::format(category, name).filter(|f| f.contains("__data_loc")) else {
        return Ok(Vec::new());
    };
    let attr = PerfEventAttr::counting(tracefs::id_in(&format).context("the tracepoint's format has no id")?);
    let processors = aya::util::online_cpus().map_err(|(path, e)| anyhow!("{path}: {e}"))?;
    let mut opened = Vec::new();
    for cpu in processors.into_iter().filter(|&cpu| cpu != 0) {
        match inherit::open(&attr, Whose::Everyone { cpu }) {
            Ok(event) => opened.push(event),
            // It has gone offline since it was listed.
            Err(e) if e.raw_os_error() == Some(libc::ENODEV) => {}
            Err(e) => return Err(e).with_context(|| format!("cannot open the event on processor {cpu}")),
        }
    }
    Ok(opened)
}
