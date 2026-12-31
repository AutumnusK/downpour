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

mod http;
mod scheduler;

pub use http::{HttpObjectSpec, run_http_object_batch};
pub use scheduler::{BatchReport, ObjectBatchOptions, ObjectConsumer};
