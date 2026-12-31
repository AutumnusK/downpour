//! Byte-range and single-stream file download primitives.

mod engine;
mod journal;
mod lock;
mod plan;
mod probe;
mod resume;
mod sink;
mod space;

pub use engine::{FileDownloadEngine, FileDownloadMode, FileDownloadReport, FileDownloadRequest};
pub use sink::CommitPolicy;
