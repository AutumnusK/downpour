//! A general-purpose concurrent download engine for Rust.
//!
//! `downpour` is under active development. The public API is not stable yet.
//!
//! The crate provides two download models over one shared core:
//!
//! - parallel byte-range downloads for a single large resource;
//! - bounded concurrent object batches for many independent objects.
//!
//! Object batches have two layers. [`run_object_batch`] is the
//! transport-independent scheduler: callers implement [`ObjectFetcher`] to
//! supply indexed objects and [`ObjectConsumer`] to accept them. The HTTP layer
//! adds validated requests through [`HttpObjectSpec`] and exposes batches
//! through [`Downloader::download_objects`] on the same scheduler.
//!
//! All remote input is treated as untrusted. The library does not install or
//! execute downloaded content.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod cancel;
pub mod config;
pub mod downloader;
pub mod error;
pub mod policy;
pub mod progress;
pub mod retry;
pub mod verify;

mod fetch;
mod file;
mod http_meta;
mod ip_policy;
mod object;
mod parse;
mod source;
mod transport;

pub use bytes::Bytes;
pub use cancel::ControlToken;
pub use config::DownloadConfig;
pub use downloader::Downloader;
pub use error::{DownloadError, DownloadErrorKind};
pub use file::{CommitPolicy, FileDownloadMode, FileDownloadReport, FileDownloadRequest};
pub use object::{
    BatchReport, HttpObjectSpec, ObjectBatchOptions, ObjectConsumer, ObjectFetcher,
    run_object_batch,
};
pub use policy::UrlPolicy;
pub use progress::{DownloadProgress, ProgressStage, ProgressTracker};
pub use reqwest::header::{HeaderMap, HeaderValue};
pub use url::Url;
pub use verify::Blake3Digest;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    //! Stable Rust adapter functions used by the `cargo-fuzz` targets in `fuzz/`.
    //!
    //! These functions are hidden from rendered documentation and exist only
    //! when the non-default `fuzzing` feature is enabled. Every function treats
    //! its input as untrusted, bounds resource use, and never includes input
    //! bytes in its return value.

    /// Exercises the byte `Content-Range` parser with bounded input.
    #[must_use]
    pub fn content_range(input: &[u8]) -> bool {
        super::parse::fuzz::content_range(input)
    }

    /// Exercises the `Retry-After` parser with bounded input.
    #[must_use]
    pub fn retry_after(input: &[u8]) -> bool {
        super::parse::fuzz::retry_after(input)
    }

    /// Exercises the `CHECKSUMS.b3` parser with bounded input.
    #[must_use]
    pub fn checksums_b3(input: &[u8]) -> bool {
        super::parse::fuzz::checksums_b3(input)
    }

    /// Exercises the in-memory journal frame parser with bounded input.
    #[must_use]
    pub fn journal(input: &[u8]) -> bool {
        super::parse::fuzz::journal(input)
    }

    /// Exercises the resume record decoder with bounded input.
    #[must_use]
    pub fn resume_record(input: &[u8]) -> bool {
        super::parse::fuzz::resume_record(input)
    }

    /// Exercises HTTP metadata parsers and returns a bitmask of accepted paths.
    #[must_use]
    pub fn http_metadata(input: &[u8]) -> u16 {
        super::parse::fuzz::http_metadata(input)
    }
}
