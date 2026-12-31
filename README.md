# downpour

[![CI](https://github.com/AutumnusK/downpour/actions/workflows/ci.yml/badge.svg)](https://github.com/AutumnusK/downpour/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/downpour.svg)](https://crates.io/crates/downpour)
[![docs.rs](https://img.shields.io/docsrs/downpour)](https://docs.rs/downpour)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

`downpour` is a general-purpose concurrent download engine for Rust. It is designed for applications that need fast HTTP(S) downloads with bounded resource use, resumable transfers, and verifiable output.

> **Status:** published on crates.io. Early development continues; the public API is still unstable.

## Scope

The library has two download models and one transport-independent object scheduler that share the same retry, concurrency, and observability core.

- `Downloader::download_file` and `FileDownloadRequest` split one HTTP(S) resource into byte ranges and download them in parallel. Servers that do not support range requests fall back to a single stream.
- `Downloader::download_objects` and `HttpObjectSpec` download many independent HTTP objects with bounded concurrency. This fits chunked formats and workloads with thousands of small files.
- `run_object_batch`, `ObjectFetcher`, and `ObjectConsumer` run a bounded object batch through a caller-provided transport. HTTP object batches use the same scheduler.

`downpour` leaves application-specific logic outside the crate. It downloads and validates bytes. It does not parse game manifests, install files, or launch processes.

## Capabilities

- Parallel range downloads with ETag and `If-Range` checks
- Multiple sources with failover and per-source cooldowns
- Retry policies with exponential backoff and `Retry-After`
- Resumable downloads backed by an append-only journal
- Fast and full resume modes; relaxed durability requires full resume verification
- Durable commit ordering: write, sync, rename, then persist the parent directory
- Process-level lock on partial files
- Disk-space preflight and clean ENOSPC handling
- Optional hard whole-file length limit checked before partial-file creation
- Transport-independent bounded object scheduling for custom fetchers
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

The example compiles with `cargo check --example download_file`. The crate is available with `cargo add downpour`; API documentation is on <https://docs.rs/downpour>.

## File downloads

`FileDownloadRequest::new` takes one or more source URLs and the partial and destination paths. Builder methods configure verification and publication:

```rust
let request = FileDownloadRequest::new([primary, fallback], "archive.bin.part", "archive.bin")
    .with_expected_digest(expected_digest)
    .with_max_total_bytes(512 * 1024 * 1024)
    .with_commit_policy(CommitPolicy::ReplaceExisting);
```

- Without an expected digest, recovery verifies completed ranges from the partial file and journal. With a digest, fast resume can trust validated checkpoints and still verifies the complete file before commit.
- `max_total_bytes` is checked after metadata probing and before a `.part` file is opened.
- `CommitPolicy::RefuseOverwrite` is the default. Use `ReplaceExisting` only when replacing the destination is intended.
- Clones of `ControlToken` share pause, resume, and terminal cancel state. `ProgressTracker::subscribe` returns a `watch` receiver for UI or logging updates.

[`examples/download_file.rs`](examples/download_file.rs) shows the request, progress subscription, and `max_total_bytes` flow. Call `pause`, `resume`, or `cancel` on `ControlToken` from another task when the user asks to control the transfer.

## Object batches

Use `Downloader::download_objects` for independent HTTP objects. Each `HttpObjectSpec` supplies its URL, headers, and explicit `max_body_bytes`; `ObjectConsumer` receives successful responses with their original indices. The batch is fail-fast and keeps at most `ObjectBatchOptions::max_in_flight` tasks active.

[`examples/http_object_batch.rs`](examples/http_object_batch.rs) shows the complete HTTP setup. For a custom transport, implement `ObjectFetcher` and `ObjectConsumer` and call `run_object_batch` directly:

```rust
let report = run_object_batch(
    fetcher,
    consumer,
    object_count,
    ObjectBatchOptions { max_in_flight: 16 },
    control,
    progress,
)
.await?;
```

[`examples/generic_object_batch.rs`](examples/generic_object_batch.rs) is a complete in-memory implementation. The scheduler owns concurrency, fail-fast cancellation, and progress updates; the fetcher can use any source.

## Errors and URL policy

Every operation returns `Result<_, DownloadError>`. The error exposes `kind()` and a stable `reason_code()`; it does not retain URLs, local paths, headers, tokens, or upstream error text.

```rust
match downloader.download_file(&request, &control, &progress).await {
    Ok(report) => println!("{} bytes, digest {}", report.total_bytes, report.digest),
    Err(error) if error.kind() == DownloadErrorKind::Cancelled => {}
    Err(error) => eprintln!("download failed: {error}"),
}
```

`UrlPolicy` requires an explicit origin allowlist and rejects query strings unless `allow_query(true)` is enabled. Redirects and non-identity response encodings are rejected, and the transport does not use system proxies.

## Design notes

The download core uses Tokio for asynchronous networking and a bounded blocking I/O worker pool for file writes. Network tasks do not own unbounded memory or spawn unbounded tasks.

Partial downloads are written to a `.part` file through positioned writes. A partial file is protected by an OS-level exclusive lock so two processes cannot modify it at once. When resumable mode is enabled, progress is stored in an append-only journal. Recovery checks the journal, the physical partial-file length, and the source validator before continuing.

Fast resume does not treat file modification times as an integrity signal. It skips per-segment rehashing only when the caller supplies an expected whole-file BLAKE3 digest, which is still verified before commit. Without that digest, recovery performs full segment verification. Relaxed durability requires full resume verification and is rejected when combined with fast resume.

Every response is treated as untrusted input. Range responses must include a valid `Content-Range`, a matching length, an unchanged validator, and no non-identity content encoding. Limits on response size, timeouts, retries, and concurrency apply by default. `FileDownloadRequest::with_max_total_bytes` rejects an oversized resource immediately after probing, before the partial file is opened.

TLS support uses rustls. The crate does not use `unsafe` code.

## Publishing

Pushing a version tag publishes the crate. The tag must be `v` plus the exact package version in `Cargo.toml`, for example `v0.2.0`. The workflow runs formatting, Clippy, tests, rustdoc, and `cargo package` before `cargo publish --locked`.

The workflow uses crates.io Trusted Publishing through GitHub OIDC. Configure this repository and `.github/workflows/publish.yml` as a trusted publisher in crates.io; no long-lived crates.io token is stored in GitHub.

## Development

Requirements:

- Rust 1.85.0 or newer
- Cargo

Run the local checks:

```sh
cargo fmt --all -- --check
cargo check --all-targets --all-features --locked
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked
cargo deny check
cargo audit
```

Formatting, Clippy, tests, and documentation run on Linux and Windows with Rust 1.85.0 and current stable. Dependency policy, audit, and a 93% line-coverage floor with `cargo llvm-cov` run in dedicated Ubuntu jobs.

The fuzz harnesses live under `fuzz/`. They cover `Content-Range`, `Retry-After`, `CHECKSUMS.b3`, journal frames, resume records, and HTTP metadata. Normal tests load the committed seeds under `testdata/fuzz_seeds/` and run truncation, mutation, and deterministic pseudo-random cases without requiring nightly or `cargo-fuzz`. The fuzz package is independent of the library MSRV and uses stable tooling for compile checks. To run them or longer libFuzzer sessions, see [`fuzz/README.md`](fuzz/README.md):

```sh
cargo +stable check --manifest-path fuzz/Cargo.toml --all-targets --locked
```

Run the reduced loopback benchmark before a full measurement:

```sh
cargo run --release --example bench_loopback -- --smoke
```

The committed benchmark report is at [`benchmarks/loopback-report.md`](benchmarks/loopback-report.md). It records the host, commands, raw timings, and limitations for the current defaults.

## License

Licensed under the [MIT License](LICENSE).
