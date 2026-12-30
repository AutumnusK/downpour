//! Byte-range planning for single-resource downloads.

// The planner is consumed by the range downloader in the next integration step.
#![allow(dead_code, unused_imports)]

mod plan;

pub use plan::{ByteSegment, PlanError, SegmentPlan, SegmentPlanConfig, plan_segments};
