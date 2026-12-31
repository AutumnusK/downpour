# Loopback benchmark report

Status: exploratory evidence. No default in `src/config.rs` was changed.

## Environment

- OS: Windows 11 x64, build 10.0.26300
- CPU: 13th Gen Intel Core i5-13600KF, 14 cores / 20 logical processors
- Memory: 32 GiB visible RAM
- Toolchain at measurement time: Rust 1.101.0, edition 2024 (current MSRV is Rust 1.85.0)
- Build: release (`debug_assertions=false`)
- Tokio runtime: 8 worker threads shared by the benchmark client and loopback server
- Storage: a temporary directory under the repository's `target` directory

The host was not isolated. Other local work could affect timing, and the measured run contains a few visible outliers.

## Commands

```sh
cargo run --release --example bench_loopback -- --smoke --work-dir target/loopback-bench-temp
cargo run --release --example bench_loopback -- --iterations 3 --work-dir target/loopback-bench-temp
```

The benchmark prints one tab-separated row per run. Peak process memory is reported as `N/A` because the tool does not use platform-specific memory APIs.

## Scenarios

### Single file

- Size: 1 GiB (`1,073,741,824` bytes).
- Connections: 1, 4, 8, and 16 concurrent range downloads.
- Configuration: `DownloadConfig::default()` except `max_per_download`, which is set to the tested connection count for that row.
- Transfer path: public `Downloader::download_file`, range probing with `Range: bytes=0-0`, concurrent `If-Range` range requests, journal checkpoints, final whole-file BLAKE3, durable commit.
- Verification: reported mode, total bytes, downloaded bytes, reused bytes, reported digest, independent `hash_file` digest, part/journal cleanup, and exact loopback server byte accounting.

### Object batch

- Objects: 256 independent objects.
- Object size: 1 MiB (`1,048,576` bytes) per object.
- Total accepted bytes: 256 MiB (`268,435,456` bytes).
- API: public `Downloader::download_objects` with `HttpObjectSpec`, `ObjectBatchOptions { max_in_flight: 16 }`, and an `ObjectConsumer`.
- Consumer work: each object's length and BLAKE3 digest are checked inside `consume`; this cost is included in the row.

### Configuration comparisons

All comparison rows use a 256 MiB control file and 8 connections. They are sensitivity measurements, not proposed new defaults.

- Durability: `DurabilityPolicy::Durable` versus `Relaxed`, with a 1 MiB piece size. `Relaxed` uses the required `ResumeVerificationMode::Full`; fresh-download timing is not expected to depend on the resume verification setting.
- Piece size: fixed 256 KiB, 1 MiB, and 4 MiB segments under `DurabilityPolicy::Durable`.
- Resume verification: a first download is stopped after 128 MiB of checkpointed range data. The resulting `.part` and `.journal` are copied into two independent case directories. Each copy is resumed through the public API against a fresh loopback server with either `ResumeVerificationMode::Fast` or `Full`, with the whole-file expected digest present. Both rows download the remaining 128 MiB; Fast skips rehashing the 128 MiB of completed segments, while Full rehashes them before reuse.

## Loopback server fidelity

The server is implemented in `examples/bench_loopback.rs` and is used by every row.

- Supports `GET` and `HEAD`, including `HEAD` responses with GET-equivalent metadata and no body.
- Implements a single `bytes` range, open-ended ranges, suffix ranges, `206 Partial Content`, `416 Range Not Satisfiable`, `Content-Range`, and exact `Content-Length`.
- Serves a strong `ETag` and `Last-Modified`, honors `If-Range` when either validator matches, and falls back to `200 OK` with the complete representation when `If-Range` does not match.
- Sends `Accept-Ranges: bytes`, no `Content-Encoding`, and HTTP/1.1 keep-alive.
- Does not bypass the client's response validation. The engine still performs probe validation, partial-response validation, per-segment digesting, journal durability, final BLAKE3 verification, and commit.
- The downloader's current probe path uses GET with Range: bytes=0-0, so the measurement rows primarily exercise GET; HEAD is implemented for the same resource metadata and no-body semantics.

Every benchmark row verified its result with `verified=true`. Full-file rows served exactly file size plus one probe byte; each resume row served exactly its remaining bytes plus one probe byte.

## Repeatability and limits

- Each measured value is the wall-clock time of the public download operation only. Server startup, expected-digest setup, request construction, and result teardown are outside the timer.
- The reported throughput is `logical_bytes / wall_time` in MiB/s. For resume rows, logical bytes are the full 256 MiB file, while `downloaded_bytes` and `reused_bytes` identify the actual split.
- The client and server share one host, one CPU, and one Tokio runtime. Loopback has negligible RTT and no TLS, so these numbers do not predict wide-area CDN throughput.
- The OS page cache and storage device affect write and final-verification timings.
- One Fast resume run was slower than its paired Full run (`783.46 ms` versus `695.21 ms`). The other two pairs favored Fast. The resume median is directional evidence, not a statistically controlled result.
- The benchmark does not measure peak memory. A portable result would require a separate platform-specific tool.

## Measurements

Each row below is from three runs. Times are milliseconds; throughput is computed from the median wall time.

| Scenario | Configuration | Run 1 | Run 2 | Run 3 | Median | Median MiB/s |
|---|---|---:|---:|---:|---:|---:|
| single_file | connections=1 | 8049.50 | 8205.25 | 8557.46 | 8205.25 | 124.80 |
| single_file | connections=4 | 2707.75 | 2744.17 | 3638.68 | 2744.17 | 373.16 |
| single_file | connections=8 | 3028.60 | 3095.06 | 3413.69 | 3095.06 | 330.85 |
| single_file | connections=16 | 3161.33 | 2960.47 | 3023.77 | 3023.77 | 338.65 |
| object_batch | max_in_flight=16 | 88.86 | 89.68 | 86.32 | 88.86 | 2881.07 |
| durability | durable; connections=8 | 745.88 | 746.36 | 751.59 | 746.36 | 343.00 |
| durability | relaxed; connections=8 | 406.92 | 405.23 | 417.61 | 406.92 | 629.11 |
| piece_size | 256 KiB; durable; connections=8 | 1468.58 | 1434.18 | 1780.56 | 1468.58 | 174.32 |
| piece_size | 1 MiB; durable; connections=8 | 768.86 | 773.53 | 740.81 | 768.86 | 332.96 |
| piece_size | 4 MiB; durable; connections=8 | 581.57 | 884.52 | 611.38 | 611.38 | 418.72 |
| resume_verification | Fast; connections=8 | 556.89 | 783.46 | 575.10 | 575.10 | 445.14 |
| resume_verification | Full; connections=8 | 728.25 | 695.21 | 722.26 | 722.26 | 354.44 |

The reduced smoke run also passed all checks with 64 MiB file, 16 × 256 KiB objects, 32 MiB control file, and 8 MiB resumed state.

## Findings and recommendation

Keep the current defaults in `src/config.rs`:

- `ConnectionLimits { max_total: 64, max_per_download: 8, max_per_origin: 16 }`
- `PieceSizePolicy { min_bytes: 64 KiB, initial_bytes: 1 MiB, max_bytes: 64 MiB }`
- `DurabilityPolicy::Durable`
- `ResumeVerificationMode::Fast`

The loopback data does not justify changing them.

- **`max_per_download`:** Four connections had the best median single-file result (373.16 MiB/s versus 330.85 MiB/s at 8 and 338.65 MiB/s at 16), but 4 also produced the largest spread (2707.75-3638.68 ms). Loopback has negligible latency and no competing download queue, where additional connections have little value. Lowering the default from 8 to 4 could reduce throughput on high-latency or throttled real-world sources. Keep 8 until a real CDN and concurrent-download test supports a change.
- **Piece size:** A 4 MiB piece was 20.5% faster than 1 MiB at median (611.38 ms versus 768.86 ms), while 256 KiB was 1.91x slower than 1 MiB. The 4 MiB gain is consistent with fewer durable per-segment journal and `sync_data` operations, but larger pieces also increase the work lost on interruption and reduce resume granularity. Keep 1 MiB as the balanced default. A 4 MiB default would need additional tests for interrupted-transfer waste and wider network conditions.
- **Durability:** `Relaxed` was 1.83x faster than `Durable` (406.92 ms versus 746.36 ms), but it explicitly drops power-loss guarantees and requires `Full` resume verification. Keep `Durable` as the default and treat `Relaxed` as a caller opt-in.
- **Resume verification:** `Fast` had the better median (575.10 ms versus 722.26 ms for `Full`, 20.4% less wall time on the resume run). The advantage is consistent with skipping the extra 128 MiB rehash, though one Fast run was an outlier. Note that the engine already forces full rehashing when no whole-file expected digest is supplied. Keep `Fast` as the default with `Durable` and keep `Full` available for integrity-heavy callers or any `Relaxed` configuration.
- **Object batch:** The 256 × 1 MiB batch completed at 2881.07 MiB/s with `max_in_flight=16`, with every per-object digest and byte count accepted. This supports retaining the current `ObjectBatchOptions` default of 16.