//! Object scheduling and HTTP object batch adapters.
//!
//! [`run_object_batch`] is the transport-independent scheduler. It fetches
//! indexed objects through [`ObjectFetcher`], passes successful bytes to an
//! [`ObjectConsumer`], and enforces bounded concurrency, fail-fast handling,
//! cooperative pause/cancellation, and progress reporting.
//!
//! [`HttpObjectSpec`] adds validated HTTP request metadata, and
//! [`run_http_object_batch`] runs an HTTP object batch on the same scheduler.

mod http;
mod scheduler;

pub use http::{HttpObjectSpec, run_http_object_batch};
pub use scheduler::{
    BatchReport, ObjectBatchOptions, ObjectConsumer, ObjectFetcher, run_object_batch,
};
