# downpour

[![CI](https://github.com/AutumnusK/downpour/actions/workflows/ci.yml/badge.svg)](https://github.com/AutumnusK/downpour/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

`downpour` is a general-purpose concurrent download engine for Rust. It is designed for applications that need fast HTTP(S) downloads with bounded resource use, resumable transfers, and verifiable output.

> **Status:** early development. The public API is unstable, and no crates.io release exists yet.

## Scope

The library is built around two APIs that share the same transport, retry, concurrency, and observability core.

- `Downloader::download_file` and `FileDownloadRequest` split one HTTP(S) resource into byte ranges and download them in parallel. Servers that do not support range requests fall back to a single stream.
- `Downloader::download_objects` and `HttpObjectSpec` download many independent objects with bounded concurrency. This fits chunked formats and workloads with thousands of small files.

`downpour` leaves application-specific logic outside the crate. It downloads and validates bytes. It does not parse game manifests, install files, or launch processes.

## Capabilities

- Parallel range downloads with ETag and `If-Range` checks
- Multiple sources with failover and per-source cooldowns
- Retry policies with exponential backoff and `Retry-After`
- Resumable downloads backed by an append-only journal
- Fast and full resume modes
- Durable commit ordering: write, sync, rename, then persist the parent directory
- Process-level lock on partial files
- Disk-space preflight and clean ENOSPC handling
- BLAKE3-256 verification plus caller-provided verifiers
- Cooperative cancellation, pause/resume, and progress events
- Strict HTTPS, origin, redirect, and DNS policies
- `tracing` instrumentation without installing a subscriber

## Quick start

The repository includes a compile-checked example at [`examples/download_file.rs`](examples/download_file.rs):

```rust
use downpour::{ControlToken, DownloadConfig, Downloader, FileDownloadRequest, ProgressTracker, Url, UrlPolicy};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = Url::parse("https://example.com/archive.bin")?;
    let policy = UrlPolicy::builder()
        .allow_origin_str("https://example.com")?
        .build()?;
    let downloader = Downloader::new(policy, DownloadConfig::default())?;

    let request = FileDownloadRequest::new([url], "archive.bin.part", "archive.bin");
    let control = ControlToken::new();
    let progress = ProgressTracker::new();

    let report = downloader
        .download_file(&request, &control, &progress)
        .await?;
    println!("{} bytes, digest {}", report.total_bytes, report.digest);
    Ok(())
}
```

The example compiles with `cargo check --example download_file`. The crate is not yet published on crates.io, so a future release will document the external Cargo dependency next.

## Design notes

The download core uses Tokio for asynchronous networking and a bounded blocking I/O worker pool for file writes. Network tasks do not own unbounded memory or spawn unbounded tasks.

Partial downloads are written to a `.part` file through positioned writes. A partial file is protected by an OS-level exclusive lock so two processes cannot modify it at once. When resumable mode is enabled, progress is stored in an append-only journal. Recovery checks the journal, the partial file, and the source validator before continuing.

Every response is treated as untrusted input. Range responses must include a valid `Content-Range`, a matching length, an unchanged validator, and no non-identity content encoding. Limits on response size, timeouts, retries, and concurrency apply by default.

TLS support uses rustls. The crate does not use `unsafe` code.

## Development

Requirements:

- Rust 1.101.0
- Cargo

Run the local checks:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo doc --no-deps --all-features
```

Fuzzing targets will cover the journal, `Content-Range`, `Retry-After`, and checksum parsers.

## License

Licensed under the [MIT License](LICENSE).