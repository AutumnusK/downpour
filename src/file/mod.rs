//! Byte-range planning and file primitives for single-resource downloads.

// The file helpers are wired into the range downloader in the next integration step.
#![allow(dead_code, unused_imports)]

mod journal;
mod lock;
mod plan;
mod resume;
mod sink;
mod space;

pub use lock::{PartFileLock, lock_part_file};
pub use plan::{ByteSegment, PlanError, SegmentPlan, SegmentPlanConfig, plan_segments};
pub use space::{FsSpaceProbe, SpaceProbe, ensure_free_space, required_free_bytes};
