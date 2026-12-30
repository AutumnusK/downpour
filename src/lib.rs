//! A general-purpose concurrent download engine for Rust.
//!
//! `downpour` is under active development. The public API is not stable yet,
//! and no crates.io release is available.
//!
//! The crate is intended to provide two download models over one shared core:
//!
//! - parallel byte-range downloads for a single large resource;
//! - bounded concurrent downloads for many independent objects.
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
pub use object::{BatchReport, HttpObjectSpec, ObjectBatchOptions, ObjectConsumer};
pub use policy::UrlPolicy;
pub use progress::{DownloadProgress, ProgressStage, ProgressTracker};
pub use reqwest::header::{HeaderMap, HeaderValue};
pub use url::Url;
pub use verify::Blake3Digest;
