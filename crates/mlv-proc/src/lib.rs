//! Linux data collection for memlive.
//!
//! Everything here works through `/proc`, which needs no special privileges
//! for processes of the same user. Two collector threads produce the events of
//! `mlv-core`: the poller (mapping list, threads, counters, smaps) and the
//! residency watcher (page tables through pagemap). The model never needs to
//! know which source an event came from.

pub mod capture;
pub mod clock;
pub mod computer;
pub mod corefile;
pub mod debugfile;
pub mod doctor;
pub mod elffile;
pub mod exit;
pub mod exit_copy;
pub mod heapwalk;
pub mod idle;
pub mod inject;
#[cfg(target_arch = "x86_64")]
mod interrupted;
pub mod launch;
pub mod limits;
pub mod look;
pub mod mapped;
pub mod memory;
pub mod pagemap;
pub mod parse;
pub mod pause;
pub mod pointers;
pub mod poller;
mod programs;
pub mod residency;
pub mod rest;
mod ripples;
pub mod search;
pub mod segments;
pub mod sequencer;
pub mod sharing;
pub mod stand_in;
pub mod stop;
pub mod stored;
pub mod symtab;
pub mod target;
pub mod trial;
#[cfg(target_arch = "x86_64")]
mod waits;
/// On aarch64 no call can be made again that a stop ended, so none needs the
/// time that is left.
#[cfg(target_arch = "aarch64")]
mod waits {
    pub(crate) struct Waits;
    pub(crate) enum End {}

    impl Waits {
        pub(crate) fn of(_pid: u32, _tids: &[u32]) -> Waits {
            Waits
        }

        pub(crate) fn end(&self, _pid: u32, _tid: u32) -> Option<End> {
            None
        }
    }

    impl End {
        pub(crate) fn give(&self, _tid: u32) {
            match *self {}
        }
    }
}
mod written;

pub use memory::ProcessMemory;
pub use poller::{PollConfig, Poller};
pub use residency::{ResidencyConfig, ResidencyWatcher, SharedMaps};
pub use target::TargetInfo;
