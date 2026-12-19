//! The `.mlvr` recording format.
//!
//! - [`mod@file`]: the on-disk layout, the [`Writer`] and the [`Reader`];
//! - [`damage`]: what is left of a recording whose writer crashed, or that was
//!   damaged, and what it lacks, and [`mod@repair`]: writing that anew;
//! - [`codec`]: how events and keyframes are encoded and compressed;
//! - [`origin`]: who wrote a recording, which every build reads whatever
//!   the format version;
//! - [`player`]: reconstructing the model at any time of a recording;
//! - [`recorder`]: the thread that records a live session while passing
//!   everything on to the viewer;
//! - `redact`: what is left of a recording read for others to see;
//! - [`output`]: how every file memlive writes is opened, safely under sudo.
//!
//! Like `mlv-core`, this crate has no Linux dependencies, so recordings made
//! on Linux can be replayed anywhere (on Unix systems: macOS too).

pub mod biography;
mod budget;
pub mod codec;
pub mod damage;
pub mod export;
pub mod file;
pub mod flight;
#[cfg(test)]
mod forms;
pub mod origin;
pub mod output;
pub mod player;
pub mod recorder;
mod redact;
pub mod repair;
pub mod wire;

pub use file::{
    ChunkKind, ChunkMeta, Damaged, Header, Index, Reader, SavedCopy, SharedIndex, Stopped, Summarizer,
    SummarizerFactory, Writer, WriterConfig,
};
pub use origin::Origin;
pub use player::{Player, Stop};
pub use recorder::{FromViewer, OutsideKeyframe, Recorder, RecordingStats, SaveRequest};
