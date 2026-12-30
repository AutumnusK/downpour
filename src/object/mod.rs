//! Bounded scheduling for independent object downloads.
//!
//! This module fetches indexed, independent objects through a
//! transport-independent interface. At most a configured number of objects
//! are in flight at once, and every spawned task is joined before the batch
//! returns. Progress updates and cooperative cancellation use the crate's
//! shared [`ProgressTracker`](crate::progress::ProgressTracker) and
//! [`ControlToken`](crate::cancel::ControlToken) types.
//!
//! [`HttpObjectFetcher`] adapts a retrying HTTP client to the scheduler without
//! duplicating its policy or retry logic.

// The object scheduler is wired into the crate root during integration.
#![allow(dead_code, unused_imports)]

mod http;
mod scheduler;

pub use http::{HttpObjectFetcher, HttpObjectSpec, run_http_object_batch};
pub use scheduler::{
    BatchReport, DEFAULT_MAX_IN_FLIGHT, MAX_IN_FLIGHT, ObjectBatchOptions, ObjectConsumer,
    ObjectFetcher, run_object_batch,
};
