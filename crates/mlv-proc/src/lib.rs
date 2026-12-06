//! Linux data collection for memlive.
//!
//! Everything here works through `/proc`, which needs no special privileges
//! for processes of the same user. Two collector threads produce the events of
//! `mlv-core`: the poller (mapping list, threads, counters, smaps) and the
//! residency watcher (page tables through pagemap). The model never needs to
//! know which source an event came from.

pub mod capture;
pub mod clock;
pub mod doctor;
pub mod exit;
pub mod heapwalk;
pub mod idle;
/// Calls made by a thread of a running program.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub mod inject;
pub mod launch;
pub mod mapped;
pub mod memory;
pub mod pagemap;
pub mod parse;
pub mod pointers;
pub mod poller;
pub mod residency;
pub mod sequencer;
pub mod sharing;
pub mod stop;
pub mod target;

pub use memory::ProcessMemory;
pub use poller::{PollConfig, Poller};
pub use residency::{ResidencyConfig, ResidencyWatcher, SharedMaps};
pub use target::TargetInfo;
