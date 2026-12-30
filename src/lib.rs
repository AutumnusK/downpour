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

pub mod config;
pub mod error;

mod parse;

mod file;

pub mod policy;
