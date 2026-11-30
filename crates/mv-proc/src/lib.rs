//! Linux data collection for mviewer.
//!
//! This crate learns about a target exclusively through `/proc`, which needs no
//! special privileges for processes of the same user. The poller converts the
//! snapshots it reads into the events of `mv-core`, so the model never needs to
//! know where data came from.

pub mod clock;
pub mod doctor;
pub mod launch;
pub mod parse;
pub mod poller;
pub mod target;

pub use poller::{PollConfig, PollMessage, Poller};
pub use target::TargetInfo;
