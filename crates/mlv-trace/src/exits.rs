//! How the target ends, as root. The eBPF programs of the kernel side's `exits`
//! report the status each of the target's threads exits with (a kprobe on
//! `do_exit`) and the processes the out-of-memory killer chose
//! (`oom:mark_victim`); the reader passes them to the target's [`ExitWatch`],
//! where the poller reads them once the process has ended. A process memlive
//! did not start ends without telling it how otherwise, before Linux 6.15 (see
//! `mlv_proc::exit`), and nothing else tells an out-of-memory kill from `kill
//! -9`.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use anyhow::{Context, Result};
use aya::Ebpf;
use aya::programs::{KProbe, TracePoint};
use mlv_ebpf_common::{Config, Record, kind};
use mlv_proc::exit::ExitWatch;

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
        p.attach("do_exit", 0).context("cannot attach to do_exit")?;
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
        p.attach("oom", "mark_victim").context("cannot attach to oom:mark_victim")?;
        Ok(())
    })();
    match oom {
        Ok(()) => watch.set_marks(),
        Err(e) => missing.push(format!("oom_victim (a kill by the out-of-memory killer): {e:#}")),
    }
}

/// How long after a thread of the target ended by SIGKILL a mark of the
/// out-of-memory killer that names it still counts: the killer marks its
/// victim right after sending the signal, and the victim's threads may all
/// end in between.
const MARK_AFTER_END_NS: u64 = 1_000_000_000;

/// How long a mark naming a thread not known to be the target's is kept,
/// for that thread's end to say whose it was: a victim ends once it runs
/// again, which a wait in the kernel can put off.
const MARK_KEPT_NS: u64 = 10_000_000_000;

/// The most marks kept at once.
const MARKS_KEPT: usize = 64;

/// What the reader passes on of the target's end.
#[derive(Default)]
pub(crate) struct Exits {
    watch: Option<Arc<ExitWatch>>,
    /// The status each thread of the target entered `do_exit` with, until
    /// the record of its end, which says whether it was the last.
    codes: HashMap<u32, i32>,
    /// The target's threads that ended by SIGKILL, and when: all of them at
    /// once, since the signal ends the whole process.
    killed: HashMap<u32, u64>,
    /// The out-of-memory killer's marks of threads not known to be the
    /// target's, and when they were made, oldest first.
    marks: VecDeque<(u32, u64)>,
}

impl Exits {
    pub(crate) fn new(watch: Option<Arc<ExitWatch>>) -> Exits {
        Exits { watch, ..Exits::default() }
    }

    /// A mark of the out-of-memory killer (`OOM_VICTIM`), of any process on
    /// the machine. It is the target's if it names the target's leader, or
    /// a thread of the target that ended by SIGKILL just before it (the
    /// killer marks its victim right after sending the signal) or ends so
    /// later: the killer names the thread whose memory map it took, another
    /// than the leader once that one has exited.
    pub(crate) fn mark(&mut self, r: &Record) {
        let Some(w) = &self.watch else { return };
        let (tid, at) = (r.args[0] as u32, r.ts_ns);
        let ended = self.killed.get(&tid).is_some_and(|&end| at.saturating_sub(end) <= MARK_AFTER_END_NS);
        if tid == w.pid() || ended {
            w.note_oom();
            return;
        }
        if self.marks.len() == MARKS_KEPT {
            self.marks.pop_front();
        }
        self.marks.push_back((tid, at));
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
                if status & 0x7f == libc::SIGKILL {
                    // A mark made before the thread ended names it.
                    if self.marks.iter().any(|&(t, at)| t == tid && r.ts_ns.saturating_sub(at) <= MARK_KEPT_NS) {
                        w.note_oom();
                    }
                    self.killed.insert(tid, r.ts_ns);
                }
            }
            kind::TASK_EXIT => {
                let (tid, last) = (r.args[0] as u32, r.args[1] != 0);
                if let Some(status) = self.codes.remove(&tid)
                    && last
                {
                    w.note_status(status, true);
                }
            }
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
        let watch = Arc::new(ExitWatch::launched(100, None));
        watch.set_traced(true);
        let mut exits = Exits::new(Some(watch.clone()));
        // A thread that called pthread_exit, then a vfork child exiting 1.
        exits.see(&record(kind::EXIT_CODE, 101, 100, 101, 0));
        exits.see(&record(kind::TASK_EXIT, 101, 100, 101, 0));
        exits.see(&record(kind::EXIT_CODE, 300, 300, 300, 1 << 8));
        exits.see(&record(kind::TASK_EXIT, 300, 300, 300, 1));
        // The out-of-memory killer, then SIGKILL in both remaining threads.
        exits.mark(&record(kind::OOM_VICTIM, 100, 100, 100, 0));
        exits.see(&record(kind::EXIT_CODE, 102, 100, 102, 9));
        exits.see(&record(kind::EXIT_CODE, 100, 100, 100, 9));
        exits.see(&record(kind::TASK_EXIT, 102, 100, 102, 0));
        exits.see(&record(kind::TASK_EXIT, 100, 100, 100, 1));
        let (info, why) = watch.info(None);
        assert_eq!((info.signal, info.oom_killed, why), (Some(9), true, None));
    }

    /// `r`, made at `ns`.
    fn at(ns: u64, r: Record) -> Record {
        Record { ts_ns: ns, ..r }
    }

    /// Whether the end of a target whose leader called `pthread_exit` is
    /// the out-of-memory killer's, when the killer's marks are those
    /// `marks` gives and its other thread then ends as `ends` says.
    fn marked(marks: impl FnOnce(&mut Exits), ends: impl FnOnce(&mut Exits)) -> bool {
        let watch = Arc::new(ExitWatch::launched(100, None));
        watch.set_traced(true);
        watch.set_marks();
        let mut exits = Exits::new(Some(watch.clone()));
        exits.see(&at(1_000, record(kind::EXIT_CODE, 100, 100, 100, 0)));
        exits.see(&at(1_000, record(kind::TASK_EXIT, 100, 100, 100, 0)));
        marks(&mut exits);
        ends(&mut exits);
        watch.info(None).0.oom_killed
    }

    /// The killer names the thread whose memory map it took: another than
    /// the leader once that one has exited, which counts once it ends by
    /// SIGKILL. Another process's mark does not count, nor one made long
    /// after the target's thread ended.
    #[test]
    fn a_mark_counts_by_the_target_s_threads() {
        let sec = 1_000_000_000;
        let end = |exits: &mut Exits| {
            exits.see(&at(2 * sec, record(kind::EXIT_CODE, 101, 100, 101, 9)));
            exits.see(&at(2 * sec, record(kind::TASK_EXIT, 101, 100, 101, 1)));
        };
        assert!(marked(|e| e.mark(&at(2 * sec - 50, record(kind::OOM_VICTIM, 101, 101, 101, 0))), end));
        assert!(!marked(|e| e.mark(&at(2 * sec - 50, record(kind::OOM_VICTIM, 555, 555, 555, 0))), end));
        // Made once every thread had ended.
        assert!(marked(
            |_| {},
            |e| {
                end(e);
                e.mark(&at(2 * sec + 2_000, record(kind::OOM_VICTIM, 101, 101, 101, 0)));
            }
        ));
        assert!(!marked(
            |_| {},
            |e| {
                end(e);
                e.mark(&at(4 * sec, record(kind::OOM_VICTIM, 101, 101, 101, 0)));
            }
        ));
        // An end by another signal: the killer's mark of a process ending
        // already, which it did not kill.
        assert!(!marked(
            |e| e.mark(&at(2 * sec - 50, record(kind::OOM_VICTIM, 101, 101, 101, 0))),
            |e| {
                e.see(&at(2 * sec, record(kind::EXIT_CODE, 101, 100, 101, 15)));
                e.see(&at(2 * sec, record(kind::TASK_EXIT, 101, 100, 101, 1)));
            }
        ));
    }
}
