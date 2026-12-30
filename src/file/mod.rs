//! Byte-range and single-stream file download primitives.

// The file module is wired into the crate root in a later integration step.
#![allow(dead_code, unused_imports)]

mod engine;
mod journal;
mod lock;
mod plan;
mod probe;
mod resume;
mod sink;
mod space;

pub use engine::{FileDownloadEngine, FileDownloadMode, FileDownloadReport, FileDownloadRequest};
pub use lock::{PartFileLock, lock_part_file};
pub use plan::{ByteSegment, PlanError, SegmentPlan, SegmentPlanConfig, plan_segments};
pub use sink::{CommitPolicy, PartFileSink};
pub use space::{FsSpaceProbe, SpaceProbe, ensure_free_space, required_free_bytes};
