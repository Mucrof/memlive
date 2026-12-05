//! How the target ends, as root. The eBPF programs of the kernel side's `exits`
//! report the status each of the target's threads exits with (a kprobe on
//! `do_exit`) and whether the out-of-memory killer chose it
//! (`oom:mark_victim`); the reader passes them to the target's [`ExitWatch`],
//! where the poller reads them once the process has ended. A process mviewer
//! did not start ends without telling it how otherwise, before Linux 6.15 (see
//! `mv_proc::exit`), and nothing else tells an out-of-memory kill from `kill
//! -9`.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use aya::Ebpf;
use aya::programs::{KProbe, TracePoint};
use mv_ebpf_common::{Config, Record, kind};
use mv_proc::exit::ExitWatch;

use crate::tracefs;

/// Where the kernel side finds the victim in `oom:mark_victim`.
pub(crate) fn configure(cfg: &mut Config) {
    cfg.oom_victim_pid = tracefs::offset("oom", "mark_victim", "pid").unwrap_or(u32::MAX);
}

/// Attaches the programs, and tells `watch` that eBPF reports the threads'
/// ends. What fails to attach goes into `missing`: the status is then read
/// as without root.
pub(crate) fn attach(ebpf: &mut Ebpf, watch: &ExitWatch, missing: &mut Vec<String>) {
    let kprobe = (|| -> Result<()> {
        let p: &mut KProbe = ebpf.program_mut("exit_code").context("missing from the object")?.try_into()?;
        p.load().context("the kernel rejected it")?;
        p.attach("do_exit", 0).context("attaching to do_exit")?;
        Ok(())
    })();
    match kprobe {
        // From Linux 6.16 the tracepoint says which thread is the last.
        Ok(()) => watch.set_traced(tracefs::offset("sched", "sched_process_exit", "group_dead").is_some()),
        Err(e) => missing.push(format!("exit_code (how the program ends): {e:#}")),
    }
    let oom = (|| -> Result<()> {
        let p: &mut TracePoint = ebpf.program_mut("oom_victim").context("missing from the object")?.try_into()?;
        p.load().context("the kernel rejected it")?;
        p.attach("oom", "mark_victim").context("attaching to oom:mark_victim")?;
        Ok(())
    })();
    if let Err(e) = oom {
        missing.push(format!("oom_victim (a kill by the out-of-memory killer): {e:#}"));
    }
}

/// What the reader passes on of the target's end.
#[derive(Default)]
pub(crate) struct Exits {
    watch: Option<Arc<ExitWatch>>,
    /// The status each thread of the target entered `do_exit` with, until
    /// the record of its end, which says whether it was the last.
    codes: HashMap<u32, i32>,
}

impl Exits {
    pub(crate) fn new(watch: Option<Arc<ExitWatch>>) -> Exits {
        Exits { watch, codes: HashMap::new() }
    }

    /// A record of the kernel side's. Only the target's own threads count:
    /// a process sharing its memory (vfork) reaches the reader as the
    /// target's, with a pid of its own.
    pub(crate) fn see(&mut self, r: &Record) {
        let Some(w) = &self.watch else { return };
        if r.tgid != w.pid() {
            return;
        }
        match r.kind {
            kind::EXIT_CODE => {
                let (tid, status) = (r.args[0] as u32, r.args[1] as i32);
                self.codes.insert(tid, status);
                w.note_status(status, false);
            }
            kind::TASK_EXIT => {
                let (tid, last) = (r.args[0] as u32, r.args[1] != 0);
                if let Some(status) = self.codes.remove(&tid)
                    && last
                {
                    w.note_status(status, true);
                }
            }
            kind::OOM_VICTIM => w.note_oom(),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u32, tid: u32, tgid: u32, a0: u64, a1: u64) -> Record {
        Record { kind, tid, tgid, args: [a0, a1, 0, 0, 0, 0], ..Record::default() }
    }

    /// Threads end with their own status until one ends the process for
    /// all: the last thread's is the process's, and a process sharing the
    /// target's memory does not count.
    #[test]
    fn the_last_thread_s_status_is_the_process_s() {
        let watch = Arc::new(ExitWatch::launched(100));
        watch.set_traced(true);
        let mut exits = Exits::new(Some(watch.clone()));
        // A thread that called pthread_exit, then a vfork child exiting 1.
        exits.see(&record(kind::EXIT_CODE, 101, 100, 101, 0));
        exits.see(&record(kind::TASK_EXIT, 101, 100, 101, 0));
        exits.see(&record(kind::EXIT_CODE, 300, 300, 300, 1 << 8));
        exits.see(&record(kind::TASK_EXIT, 300, 300, 300, 1));
        // The out-of-memory killer, then SIGKILL in both remaining threads.
        exits.see(&record(kind::OOM_VICTIM, 100, 100, 100, 0));
        exits.see(&record(kind::EXIT_CODE, 102, 100, 102, 9));
        exits.see(&record(kind::EXIT_CODE, 100, 100, 100, 9));
        exits.see(&record(kind::TASK_EXIT, 102, 100, 102, 0));
        exits.see(&record(kind::TASK_EXIT, 100, 100, 100, 1));
        let (info, why) = watch.info(None);
        assert_eq!((info.signal, info.oom_killed, why), (Some(9), true, None));
    }
}
