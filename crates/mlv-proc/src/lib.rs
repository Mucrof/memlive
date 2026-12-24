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
pub mod target;
mod written;

pub use memory::ProcessMemory;
pub use poller::{PollConfig, Poller};
pub use residency::{ResidencyConfig, ResidencyWatcher, SharedMaps};
pub use target::TargetInfo;
