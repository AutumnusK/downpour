//! Reproducible loopback benchmarks for `downpour`'s public download APIs.
//!
//! The benchmark starts purpose-built HTTP/1.1 servers on `127.0.0.1`, drives
//! the public [`Downloader`] facade, and verifies every completed result with
//! BLAKE3. It covers single-file range downloads, bounded object batches, and
//! public configuration comparisons for durability and resume verification.
//!
//! Run the reduced smoke profile first:
//!
//! ```text
//! cargo run --release --example bench_loopback -- --smoke
//! ```
//!
//! Then run the full profile:
//!
//! ```text
//! cargo run --release --example bench_loopback
//! ```
//!
//! Use `--help` to list all size, concurrency, iteration, and temporary-file
//! options. Peak process memory is intentionally reported as `N/A`: the
//! benchmark uses no platform-specific allocation or process-memory APIs.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use downpour::config::{
    ConnectionLimits, DurabilityPolicy, PieceSizePolicy, ResumeVerificationMode,
};
use downpour::verify::{Blake3Verifier, hash_bytes, hash_file};
use downpour::{
    Blake3Digest, Bytes, ControlToken, DownloadConfig, DownloadError, DownloadErrorKind,
    Downloader, FileDownloadMode, FileDownloadReport, FileDownloadRequest, HeaderMap,
    HttpObjectSpec, ObjectBatchOptions, ObjectConsumer, ProgressStage, ProgressTracker, Url,
    UrlPolicy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

const MIB: u64 = 1024 * 1024;
const KIB: u64 = 1024;
const PATTERN_BLOCK_BYTES: usize = 64 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const SERVER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEADER_BYTES: usize = 64 * 1024;
const SINGLE_PATH: &str = "/file.bin";
const OBJECT_PREFIX: &str = "/objects/";
const ETAG: &str = "\"downpour-loopback-v1\"";
const LAST_MODIFIED: &str = "Wed, 01 Jan 2025 00:00:00 GMT";

type BenchResult<T> = Result<T, Box<dyn Error>>;

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn check(condition: bool, message: impl Into<String>) -> BenchResult<()> {
    if condition {
        Ok(())
    } else {
        Err(invalid_input(message).into())
    }
}

fn main() -> BenchResult<()> {
    let options = parse_options()?;
    if options.help {
        print_help();
        return Ok(());
    }

    let runtime_workers = std::thread::available_parallelism()
        .map(|count| count.get().min(8))
        .unwrap_or(4);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(runtime_workers)
        .enable_io()
        .enable_time()
        .build()?;

    runtime.block_on(run_benchmarks(options, runtime_workers))
}

#[derive(Debug)]
struct Options {
    file_mib: u64,
    file_concurrency: Vec<usize>,
    object_count: usize,
    object_kib: u64,
    object_in_flight: usize,
    control_mib: u64,
    control_concurrency: usize,
    resume_reused_mib: u64,
    iterations: usize,
    work_dir: Option<PathBuf>,
    keep_temp: bool,
    help: bool,
}

impl Options {
    fn full() -> Self {
        Self {
            file_mib: 1024,
            file_concurrency: vec![1, 4, 8, 16],
            object_count: 256,
            object_kib: 1024,
            object_in_flight: 16,
            control_mib: 256,
            control_concurrency: 8,
            resume_reused_mib: 128,
            iterations: 1,
            work_dir: None,
            keep_temp: false,
            help: false,
        }
    }

    fn smoke() -> Self {
        Self {
            file_mib: 64,
            file_concurrency: vec![1, 4, 8, 16],
            object_count: 16,
            object_kib: 256,
            object_in_flight: 16,
            control_mib: 32,
            control_concurrency: 8,
            resume_reused_mib: 8,
            iterations: 1,
            work_dir: None,
            keep_temp: false,
            help: false,
        }
    }
}

fn parse_options() -> BenchResult<Options> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let smoke = arguments.iter().any(|argument| argument == "--smoke");
    let mut options = if smoke {
        Options::smoke()
    } else {
        Options::full()
    };

    let mut index = 0_usize;
    while index < arguments.len() {
        let argument = arguments[index].as_str();
        match argument {
            "--smoke" => {}
            "--help" | "-h" => options.help = true,
            "--keep-temp" => options.keep_temp = true,
            "--file-mib" => {
                options.file_mib =
                    parse_u64(take_value(&arguments, &mut index, argument)?, argument)?;
            }
            "--concurrency" => {
                options.file_concurrency =
                    parse_concurrency_list(take_value(&arguments, &mut index, argument)?)?;
            }
            "--object-count" => {
                options.object_count =
                    parse_usize(take_value(&arguments, &mut index, argument)?, argument)?;
            }
            "--object-kib" => {
                options.object_kib =
                    parse_u64(take_value(&arguments, &mut index, argument)?, argument)?;
            }
            "--object-in-flight" => {
                options.object_in_flight =
                    parse_usize(take_value(&arguments, &mut index, argument)?, argument)?;
            }
            "--control-mib" => {
                options.control_mib =
                    parse_u64(take_value(&arguments, &mut index, argument)?, argument)?;
            }
            "--control-concurrency" => {
                options.control_concurrency =
                    parse_usize(take_value(&arguments, &mut index, argument)?, argument)?;
            }
            "--resume-reused-mib" => {
                options.resume_reused_mib =
                    parse_u64(take_value(&arguments, &mut index, argument)?, argument)?;
            }
            "--iterations" => {
                options.iterations =
                    parse_usize(take_value(&arguments, &mut index, argument)?, argument)?;
            }
            "--work-dir" => {
                options.work_dir =
                    Some(PathBuf::from(take_value(&arguments, &mut index, argument)?));
            }
            other => {
                return Err(invalid_input(format!("unknown argument: {other}")).into());
            }
        }
        index += 1;
    }

    if !options.help {
        validate_options(&options)?;
    }
    Ok(options)
}

fn take_value<'a>(arguments: &'a [String], index: &mut usize, flag: &str) -> BenchResult<&'a str> {
    *index += 1;
    arguments
        .get(*index)
        .map(String::as_str)
        .ok_or_else(|| invalid_input(format!("{flag} requires a value")).into())
}

fn parse_u64(value: &str, flag: &str) -> BenchResult<u64> {
    value
        .parse::<u64>()
        .map_err(|_| invalid_input(format!("{flag} expects a non-negative integer")).into())
}

fn parse_usize(value: &str, flag: &str) -> BenchResult<usize> {
    value
        .parse::<usize>()
        .map_err(|_| invalid_input(format!("{flag} expects a non-negative integer")).into())
}

fn parse_concurrency_list(value: &str) -> BenchResult<Vec<usize>> {
    let mut values = Vec::new();
    for item in value.split(',') {
        let parsed = parse_usize(item.trim(), "--concurrency")?;
        if !values.contains(&parsed) {
            values.push(parsed);
        }
    }
    if values.is_empty() {
        return Err(invalid_input("--concurrency requires at least one value").into());
    }
    Ok(values)
}
fn validate_options(options: &Options) -> BenchResult<()> {
    check(options.file_mib > 0, "--file-mib must be greater than zero")?;
    check(
        !options.file_concurrency.is_empty(),
        "--concurrency requires at least one value",
    )?;
    for &concurrency in &options.file_concurrency {
        check(
            (1..=1024).contains(&concurrency),
            "--concurrency values must be in 1..=1024",
        )?;
    }
    check(
        options.object_count > 0,
        "--object-count must be greater than zero",
    )?;
    check(
        options.object_kib > 0,
        "--object-kib must be greater than zero",
    )?;
    check(
        (1..=1024).contains(&options.object_in_flight),
        "--object-in-flight must be in 1..=1024",
    )?;
    check(
        (1..=100).contains(&options.iterations),
        "--iterations must be in 1..=100",
    )?;

    let _ = file_size(options)?;
    let _ = object_size(options)?;
    let _ = object_total_size(options)?;

    if options.control_mib > 0 {
        check(
            (1..=1024).contains(&options.control_concurrency),
            "--control-concurrency must be in 1..=1024",
        )?;
        check(
            options.resume_reused_mib < options.control_mib,
            "--resume-reused-mib must be smaller than --control-mib",
        )?;
    }
    Ok(())
}

fn file_size(options: &Options) -> BenchResult<u64> {
    options
        .file_mib
        .checked_mul(MIB)
        .ok_or_else(|| invalid_input("--file-mib overflows u64").into())
}

fn object_size(options: &Options) -> BenchResult<u64> {
    options
        .object_kib
        .checked_mul(KIB)
        .ok_or_else(|| invalid_input("--object-kib overflows u64").into())
}

fn object_total_size(options: &Options) -> BenchResult<u64> {
    let object_size = object_size(options)?;
    let count = u64::try_from(options.object_count)
        .map_err(|_| invalid_input("--object-count overflows u64"))?;
    object_size
        .checked_mul(count)
        .ok_or_else(|| invalid_input("object batch size overflows u64").into())
}

fn print_help() {
    println!(
        "Usage: cargo run --release --example bench_loopback -- [OPTIONS]\n\
         \n\
         Scenarios:\n\
         \x20 single_file         Download one file with 1/4/8/16 concurrent range connections.\n\
         \x20 object_batch         Download independent objects through Downloader::download_objects.\n\
         \x20 durability           Compare Durable and Relaxed file-download configuration.\n\
         \x20 piece_size           Compare fixed 256 KiB, 1 MiB, and 4 MiB segment sizes.\n\
         \x20 resume_verification  Compare Fast and Full resume modes after a controlled interruption.\n\
         \n\
         Options:\n\
         \x20 --smoke                     Use reduced sizes for a quick path check.\n\
         \x20 --file-mib N                Single-file size in MiB (default: 1024).\n\
         \x20 --concurrency A,B,...       Single-file concurrency list (default: 1,4,8,16).\n\
         \x20 --object-count N            Number of objects (default: 256).\n\
         \x20 --object-kib N              Bytes per object in KiB (default: 1024, i.e. 1 MiB).\n\
         \x20 --object-in-flight N        ObjectBatchOptions max_in_flight (default: 16).\n\
         \x20 --control-mib N             Size of durability/piece/resume control file (default: 256; 0 disables).\n\
         \x20 --control-concurrency N     Control-file connections (default: 8).\n\
         \x20 --resume-reused-mib N       Verified bytes seeded before resume comparison (default: 128).\n\
         \x20 --iterations N              Repetitions per scenario (default: 1).\n\
         \x20 --work-dir PATH             Parent directory for temporary benchmark files.\n\
         \x20 --keep-temp                 Preserve temporary files after the run.\n\
         \x20 --help                      Print this help."
    );
}

#[derive(Clone)]
struct PatternGenerator {
    base: Arc<[u8]>,
}

impl PatternGenerator {
    fn new() -> Self {
        let mut base = vec![0_u8; PATTERN_BLOCK_BYTES];
        let mut state = 0x243f_6a88_85a3_08d3_u64;
        for byte in &mut base {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = (state >> 32) as u8;
        }
        Self {
            base: Arc::from(base),
        }
    }

    fn fill(&self, seed: u64, offset: u64, output: &mut [u8]) {
        let mut written = 0_usize;
        while written < output.len() {
            let position = offset + written as u64;
            let block = position / PATTERN_BLOCK_BYTES as u64;
            let block_offset = (position % PATTERN_BLOCK_BYTES as u64) as usize;
            let take = (PATTERN_BLOCK_BYTES - block_offset).min(output.len() - written);
            output[written..written + take]
                .copy_from_slice(&self.base[block_offset..block_offset + take]);

            let stamp = block_stamp(seed, block);
            if block_offset < stamp.len() {
                let stamp_end = (block_offset + take).min(stamp.len());
                output[written..written + stamp_end - block_offset]
                    .copy_from_slice(&stamp[block_offset..stamp_end]);
            }
            written += take;
        }
    }

    fn digest(&self, seed: u64, size: u64) -> Blake3Digest {
        let mut verifier = Blake3Verifier::new();
        let mut buffer = vec![0_u8; PATTERN_BLOCK_BYTES];
        let mut offset = 0_u64;
        while offset < size {
            let take = usize::try_from((size - offset).min(PATTERN_BLOCK_BYTES as u64))
                .unwrap_or(PATTERN_BLOCK_BYTES);
            self.fill(seed, offset, &mut buffer[..take]);
            verifier.update(&buffer[..take]);
            offset += take as u64;
        }
        verifier.finalize()
    }
}

fn block_stamp(seed: u64, block: u64) -> [u8; 16] {
    let first = mix64(seed ^ block.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let second = mix64(first ^ 0xbb67_ae85_84ca_a73b);
    let mut stamp = [0_u8; 16];
    stamp[..8].copy_from_slice(&first.to_le_bytes());
    stamp[8..].copy_from_slice(&second.to_le_bytes());
    stamp
}

fn mix64(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn precompute_object_digests(
    pattern: &PatternGenerator,
    count: usize,
    size: u64,
) -> Arc<[Blake3Digest]> {
    let mut digests = Vec::with_capacity(count);
    for index in 0..count {
        digests.push(pattern.digest(index as u64 + 1, size));
    }
    Arc::from(digests.into_boxed_slice())
}

struct Workspace {
    root: PathBuf,
    keep: bool,
}

impl Workspace {
    fn new(parent: Option<&Path>, keep: bool) -> BenchResult<Self> {
        let parent = parent.map_or_else(std::env::temp_dir, Path::to_path_buf);
        fs::create_dir_all(&parent)?;
        let nonce = fastrand::u64(..);
        let root = parent.join(format!(
            "downpour-loopback-{}-{nonce:016x}",
            std::process::id()
        ));
        fs::create_dir(&root)?;
        Ok(Self { root, keep })
    }

    fn case_dir(&self, name: &str) -> BenchResult<CaseDir> {
        let path = self.root.join(name);
        fs::create_dir(&path)?;
        Ok(CaseDir {
            path,
            keep: self.keep,
        })
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

struct CaseDir {
    path: PathBuf,
    keep: bool,
}

impl CaseDir {
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for CaseDir {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}
#[derive(Clone, Copy)]
enum Route {
    Single { size: u64, seed: u64 },
    Objects { count: usize, object_size: u64 },
}

impl Route {
    fn resolve(self, path: &str) -> Option<(u64, u64)> {
        match self {
            Self::Single { size, seed } if path == SINGLE_PATH => Some((seed, size)),
            Self::Objects { count, object_size } => {
                let index = path.strip_prefix(OBJECT_PREFIX)?.parse::<usize>().ok()?;
                (index < count).then_some((index as u64 + 1, object_size))
            }
            Self::Single { .. } => None,
        }
    }
}

struct ResponseGate {
    allowed: usize,
    issued: AtomicUsize,
}

impl ResponseGate {
    fn new(allowed: usize) -> Self {
        Self {
            allowed,
            issued: AtomicUsize::new(0),
        }
    }

    async fn wait(&self) {
        if self.issued.fetch_add(1, Ordering::AcqRel) >= self.allowed {
            std::future::pending::<()>().await;
        }
    }
}

struct ServerState {
    pattern: PatternGenerator,
    route: Route,
    gate: Option<Arc<ResponseGate>>,
    metrics: ServerMetrics,
}

#[derive(Default)]
struct ServerMetrics {
    requests: AtomicU64,
    get_requests: AtomicU64,
    head_requests: AtomicU64,
    status_200: AtomicU64,
    status_206: AtomicU64,
    bytes_served: AtomicU64,
    active: AtomicUsize,
    max_active: AtomicUsize,
}

#[derive(Clone, Copy, Debug, Default)]
struct MetricsSnapshot {
    requests: u64,
    get_requests: u64,
    head_requests: u64,
    status_200: u64,
    status_206: u64,
    bytes_served: u64,
    max_active: usize,
}

impl ServerMetrics {
    fn enter(&self) -> ActiveGuard<'_> {
        let active = self.active.fetch_add(1, Ordering::AcqRel) + 1;
        self.max_active.fetch_max(active, Ordering::AcqRel);
        ActiveGuard { metrics: self }
    }

    fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            requests: self.requests.load(Ordering::Acquire),
            get_requests: self.get_requests.load(Ordering::Acquire),
            head_requests: self.head_requests.load(Ordering::Acquire),
            status_200: self.status_200.load(Ordering::Acquire),
            status_206: self.status_206.load(Ordering::Acquire),
            bytes_served: self.bytes_served.load(Ordering::Acquire),
            max_active: self.max_active.load(Ordering::Acquire),
        }
    }
}

struct ActiveGuard<'a> {
    metrics: &'a ServerMetrics,
}

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.metrics.active.fetch_sub(1, Ordering::AcqRel);
    }
}

struct BenchServer {
    addr: SocketAddr,
    state: Arc<ServerState>,
    shutdown: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
}

impl BenchServer {
    async fn start(
        pattern: PatternGenerator,
        route: Route,
        gate: Option<Arc<ResponseGate>>,
    ) -> BenchResult<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(ServerState {
            pattern,
            route,
            gate,
            metrics: ServerMetrics::default(),
        });
        let (shutdown, mut shutdown_rx) = watch::channel(false);
        let accept_state = Arc::clone(&state);

        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let connection_state = Arc::clone(&accept_state);
                        connections.spawn(async move {
                            handle_connection(stream, connection_state).await;
                        });
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }

            connections.abort_all();
            while connections.join_next().await.is_some() {}
        });

        Ok(Self {
            addr,
            state,
            shutdown: Some(shutdown),
            task: Some(task),
        })
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn url(&self, path: &str) -> BenchResult<Url> {
        Ok(Url::parse(&format!("http://{}{}", self.addr, path))?)
    }

    fn metrics(&self) -> MetricsSnapshot {
        self.state.metrics.snapshot()
    }

    async fn shutdown(mut self) -> BenchResult<()> {
        if let Some(sender) = self.shutdown.take() {
            let _ = sender.send(true);
        }
        if let Some(task) = self.task.take() {
            timeout(SERVER_SHUTDOWN_TIMEOUT, task)
                .await
                .map_err(|_| invalid_input("loopback server shutdown timed out"))??;
        }
        Ok(())
    }
}

impl Drop for BenchServer {
    fn drop(&mut self) {
        if let Some(sender) = self.shutdown.take() {
            let _ = sender.send(true);
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

struct RequestHead {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

impl RequestHead {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header_name, _)| header_name == name)
            .map(|(_, value)| value.as_str())
    }

    fn method_is(&self, expected: &str) -> bool {
        self.method.eq_ignore_ascii_case(expected)
    }
}
#[derive(Clone, Copy)]
struct BodyRange {
    seed: u64,
    offset: u64,
    length: u64,
}

struct PlannedResponse {
    status: u16,
    reason: &'static str,
    content_range: Option<String>,
    content_length: u64,
    body: Option<BodyRange>,
    close: bool,
}

async fn handle_connection(mut stream: TcpStream, state: Arc<ServerState>) {
    let mut input = Vec::with_capacity(2048);
    let mut body_buffer = vec![0_u8; PATTERN_BLOCK_BYTES];

    loop {
        let head = match read_request_head(&mut stream, &mut input).await {
            Ok(Some(head)) => head,
            Ok(None) => break,
            Err(_) => {
                let _ = write_minimal_error(&mut stream, 400, "Bad Request").await;
                break;
            }
        };

        state.metrics.requests.fetch_add(1, Ordering::Relaxed);
        if head.method_is("GET") {
            state.metrics.get_requests.fetch_add(1, Ordering::Relaxed);
        } else if head.method_is("HEAD") {
            state.metrics.head_requests.fetch_add(1, Ordering::Relaxed);
        }

        let response = plan_response(state.route, &head);
        if head.method_is("GET")
            && response.status == 206
            && response.content_length > 1
            && let Some(gate) = &state.gate
        {
            gate.wait().await;
        }

        let _active = state.metrics.enter();
        if response.status == 200 {
            state.metrics.status_200.fetch_add(1, Ordering::Relaxed);
        } else if response.status == 206 {
            state.metrics.status_206.fetch_add(1, Ordering::Relaxed);
        }
        if write_response(&mut stream, &state, &response, &mut body_buffer)
            .await
            .is_err()
        {
            break;
        }
        drop(_active);
        if response.close {
            break;
        }
    }
}

async fn read_request_head(
    stream: &mut TcpStream,
    input: &mut Vec<u8>,
) -> io::Result<Option<RequestHead>> {
    loop {
        if let Some(end) = input.windows(4).position(|window| window == b"\r\n\r\n") {
            let head_bytes: Vec<u8> = input.drain(..end + 4).collect();
            let text = std::str::from_utf8(&head_bytes[..end])
                .map_err(|_| invalid_input("request headers are not UTF-8"))?;
            return parse_request_head(text).map(Some);
        }

        let mut chunk = [0_u8; 4096];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            if input.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed in the middle of request headers",
            ));
        }
        input.extend_from_slice(&chunk[..read]);
        if input.len() > MAX_HEADER_BYTES {
            return Err(invalid_input("request headers exceed 64 KiB"));
        }
    }
}

fn parse_request_head(text: &str) -> io::Result<RequestHead> {
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| invalid_input("missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| invalid_input("missing request method"))?
        .to_owned();
    let target = parts
        .next()
        .ok_or_else(|| invalid_input("missing request target"))?
        .to_owned();
    let version = parts
        .next()
        .ok_or_else(|| invalid_input("missing HTTP version"))?
        .to_owned();

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid_input("malformed request header"))?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }

    Ok(RequestHead {
        method,
        target,
        version,
        headers,
    })
}

fn plan_response(route: Route, request: &RequestHead) -> PlannedResponse {
    let path = request.target.split('?').next().unwrap_or("/");
    let Some((seed, total)) = route.resolve(path) else {
        return PlannedResponse {
            status: 404,
            reason: "Not Found",
            content_range: None,
            content_length: 0,
            body: None,
            close: request_closes_connection(request),
        };
    };

    if !request.method_is("GET") && !request.method_is("HEAD") {
        return PlannedResponse {
            status: 405,
            reason: "Method Not Allowed",
            content_range: None,
            content_length: 0,
            body: None,
            close: request_closes_connection(request),
        };
    }

    let close = request_closes_connection(request);
    let if_range_matches = request
        .header("if-range")
        .is_none_or(|value| value == ETAG || value == LAST_MODIFIED);
    let range_request = request.header("range").filter(|_| if_range_matches);

    let Some(range_header) = range_request else {
        let body = request
            .method_is("GET")
            .then_some(BodyRange {
                seed,
                offset: 0,
                length: total,
            })
            .filter(|range| range.length > 0);
        return PlannedResponse {
            status: 200,
            reason: "OK",
            content_range: None,
            content_length: total,
            body,
            close,
        };
    };

    let Ok(Some((start, end))) = parse_range(range_header, total) else {
        return PlannedResponse {
            status: 416,
            reason: "Range Not Satisfiable",
            content_range: Some(format!("bytes */{total}")),
            content_length: 0,
            body: None,
            close,
        };
    };
    let length = end - start + 1;
    PlannedResponse {
        status: 206,
        reason: "Partial Content",
        content_range: Some(format!("bytes {start}-{end}/{total}")),
        content_length: length,
        body: request.method_is("GET").then_some(BodyRange {
            seed,
            offset: start,
            length,
        }),
        close,
    }
}

fn request_closes_connection(request: &RequestHead) -> bool {
    let connection = request.header("connection").unwrap_or("");
    connection.eq_ignore_ascii_case("close")
        || (request.version.eq_ignore_ascii_case("HTTP/1.0")
            && !connection.eq_ignore_ascii_case("keep-alive"))
}

fn parse_range(value: &str, total: u64) -> io::Result<Option<(u64, u64)>> {
    let Some(spec) = value.strip_prefix("bytes=") else {
        return Err(invalid_input("unsupported range unit"));
    };
    if spec.contains(',') {
        return Err(invalid_input("multiple ranges are not supported"));
    }
    let Some((start_text, end_text)) = spec.split_once('-') else {
        return Err(invalid_input("malformed byte range"));
    };
    if total == 0 {
        return Err(invalid_input("empty resource has no satisfiable range"));
    }

    if start_text.is_empty() {
        let suffix = end_text
            .parse::<u64>()
            .map_err(|_| invalid_input("invalid suffix range"))?;
        if suffix == 0 {
            return Err(invalid_input("zero-length suffix range"));
        }
        let start = total.saturating_sub(suffix);
        return Ok(Some((start, total - 1)));
    }

    let start = start_text
        .parse::<u64>()
        .map_err(|_| invalid_input("invalid range start"))?;
    if start >= total {
        return Err(invalid_input("range start exceeds resource length"));
    }
    let end = if end_text.is_empty() {
        total - 1
    } else {
        let requested_end = end_text
            .parse::<u64>()
            .map_err(|_| invalid_input("invalid range end"))?;
        if requested_end < start {
            return Err(invalid_input("range end precedes range start"));
        }
        requested_end.min(total - 1)
    };
    Ok(Some((start, end)))
}

async fn write_response(
    stream: &mut TcpStream,
    state: &ServerState,
    response: &PlannedResponse,
    body_buffer: &mut [u8],
) -> io::Result<()> {
    let mut head = String::with_capacity(256);
    write!(
        &mut head,
        "HTTP/1.1 {} {}\r\n",
        response.status, response.reason
    )
    .map_err(|_| io::Error::other("response header formatting failed"))?;
    write!(&mut head, "Content-Length: {}\r\n", response.content_length)
        .map_err(|_| io::Error::other("response header formatting failed"))?;
    write!(&mut head, "ETag: {ETAG}\r\n")
        .map_err(|_| io::Error::other("response header formatting failed"))?;
    write!(&mut head, "Last-Modified: {LAST_MODIFIED}\r\n")
        .map_err(|_| io::Error::other("response header formatting failed"))?;
    head.push_str("Accept-Ranges: bytes\r\n");
    head.push_str("Content-Type: application/octet-stream\r\n");
    if let Some(content_range) = &response.content_range {
        write!(&mut head, "Content-Range: {content_range}\r\n")
            .map_err(|_| io::Error::other("response header formatting failed"))?;
    }
    head.push_str(if response.close {
        "Connection: close\r\n\r\n"
    } else {
        "Connection: keep-alive\r\n\r\n"
    });

    stream.write_all(head.as_bytes()).await?;
    if let Some(body) = response.body {
        let mut written = 0_u64;
        while written < body.length {
            let take = usize::try_from((body.length - written).min(PATTERN_BLOCK_BYTES as u64))
                .unwrap_or(PATTERN_BLOCK_BYTES);
            state
                .pattern
                .fill(body.seed, body.offset + written, &mut body_buffer[..take]);
            stream.write_all(&body_buffer[..take]).await?;
            written += take as u64;
            state
                .metrics
                .bytes_served
                .fetch_add(take as u64, Ordering::Relaxed);
        }
    }
    stream.flush().await
}

async fn write_minimal_error(stream: &mut TcpStream, status: u16, reason: &str) -> io::Result<()> {
    let response =
        format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}
fn loopback_policy(addr: SocketAddr) -> BenchResult<UrlPolicy> {
    Ok(UrlPolicy::builder()
        .allow_loopback_for_tests(&format!("http://{addr}"))?
        .build()?)
}

fn make_downloader(addr: SocketAddr, config: DownloadConfig) -> BenchResult<Downloader> {
    Ok(Downloader::new(loopback_policy(addr)?, config)?)
}

fn config_for_concurrency(concurrency: usize) -> DownloadConfig {
    let max_total = 64_usize.max(concurrency);
    let max_per_origin = 16_usize.max(concurrency);
    DownloadConfig {
        connection_limits: ConnectionLimits {
            max_total,
            max_per_download: concurrency,
            max_per_origin,
        },
        ..DownloadConfig::default()
    }
}

fn fixed_piece_size(piece_bytes: u64) -> PieceSizePolicy {
    PieceSizePolicy {
        min_bytes: piece_bytes,
        initial_bytes: piece_bytes,
        max_bytes: piece_bytes,
    }
}

#[derive(Clone, Copy)]
struct ExpectedReport {
    total_bytes: u64,
    downloaded_bytes: u64,
    reused_bytes: u64,
    digest: Blake3Digest,
}

fn verify_file_download(
    destination: &Path,
    report: &FileDownloadReport,
    expected: ExpectedReport,
) -> BenchResult<()> {
    check(
        report.mode == FileDownloadMode::Range,
        "expected Range transfer mode",
    )?;
    check(
        report.total_bytes == expected.total_bytes,
        "report total_bytes mismatch",
    )?;
    check(
        report.downloaded_bytes == expected.downloaded_bytes,
        "report downloaded_bytes mismatch",
    )?;
    check(
        report.reused_bytes == expected.reused_bytes,
        "report reused_bytes mismatch",
    )?;
    check(report.digest == expected.digest, "report digest mismatch")?;
    let actual = hash_file(destination)?;
    check(actual == expected.digest, "independent BLAKE3 mismatch")?;
    Ok(())
}

fn verify_full_file_metrics(metrics: MetricsSnapshot, body_bytes: u64) -> BenchResult<()> {
    check(
        metrics.requests == metrics.get_requests,
        "unexpected non-GET request in file benchmark",
    )?;
    check(
        metrics.head_requests == 0,
        "unexpected HEAD request in file benchmark",
    )?;
    check(
        metrics.status_206 == metrics.get_requests,
        "file benchmark did not receive only 206 responses",
    )?;
    let expected_served = body_bytes
        .checked_add(1)
        .ok_or_else(|| invalid_input("server byte count overflow"))?;
    check(
        metrics.bytes_served == expected_served,
        format!(
            "server served {} bytes, expected {expected_served}",
            metrics.bytes_served
        ),
    )?;
    check(
        metrics.max_active >= 1,
        "server never observed an active transfer",
    )?;
    Ok(())
}

fn verify_cleanup(part: &Path, journal: &Path) -> BenchResult<()> {
    check(!part.exists(), "successful download left the part file")?;
    check(!journal.exists(), "successful download left the journal")?;
    Ok(())
}

fn journal_path(part: &Path) -> PathBuf {
    let mut value = part.as_os_str().to_os_string();
    value.push(".journal");
    PathBuf::from(value)
}

struct ResumeSeed {
    _dir: CaseDir,
    part: PathBuf,
    journal: PathBuf,
}

#[derive(Clone, Copy, Debug)]
struct Measurement {
    scenario: &'static str,
    logical_bytes: u64,
    wall: Duration,
    downloaded_bytes: u64,
    reused_bytes: u64,
    server_requests: u64,
    server_bytes: u64,
    run: usize,
}

impl Measurement {
    fn print(&self, config: &str) {
        let seconds = self.wall.as_secs_f64();
        let throughput_mib_s = if seconds > 0.0 {
            self.logical_bytes as f64 / MIB as f64 / seconds
        } else {
            0.0
        };
        println!(
            "{}\t{}\t{}\t{}\t{:.3}\t{:.2}\t{}\t{}\t{}\t{}\ttrue",
            self.scenario,
            config,
            self.run,
            self.logical_bytes,
            seconds * 1000.0,
            throughput_mib_s,
            self.downloaded_bytes,
            self.reused_bytes,
            self.server_requests,
            self.server_bytes
        );
    }
}
async fn run_benchmarks(options: Options, runtime_workers: usize) -> BenchResult<()> {
    let file_bytes = file_size(&options)?;
    let object_bytes = object_size(&options)?;
    let object_total = object_total_size(&options)?;
    let control_bytes = options
        .control_mib
        .checked_mul(MIB)
        .ok_or_else(|| invalid_input("--control-mib overflows u64"))?;
    let resume_reused_bytes = options
        .resume_reused_mib
        .checked_mul(MIB)
        .ok_or_else(|| invalid_input("--resume-reused-mib overflows u64"))?;

    let workspace = Workspace::new(options.work_dir.as_deref(), options.keep_temp)?;
    let pattern = PatternGenerator::new();

    let setup_start = Instant::now();
    let file_digest = pattern.digest(0, file_bytes);
    let file_digest_ms = setup_start.elapsed().as_secs_f64() * 1000.0;

    let object_setup_start = Instant::now();
    let object_digests = precompute_object_digests(&pattern, options.object_count, object_bytes);
    let object_digest_ms = object_setup_start.elapsed().as_secs_f64() * 1000.0;

    println!("# downpour loopback benchmark");
    println!("debug_assertions={}", cfg!(debug_assertions));
    println!("os={}", std::env::consts::OS);
    println!("arch={}", std::env::consts::ARCH);
    println!(
        "logical_cpus={}",
        std::thread::available_parallelism().map_or(0, usize::from)
    );
    println!("runtime_workers={runtime_workers}");
    println!("iterations={}", options.iterations);
    println!("single_file_bytes={file_bytes}");
    println!(
        "single_file_concurrency={}",
        options
            .file_concurrency
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    println!("file_digest_setup_ms={file_digest_ms:.3}");
    println!("object_size_bytes={object_bytes}");
    println!("object_count={}", options.object_count);
    println!("object_total_bytes={object_total}");
    println!("object_batch_max_in_flight={}", options.object_in_flight);
    println!("object_digest_setup_ms={object_digest_ms:.3}");
    println!("control_file_bytes={control_bytes}");
    println!("resume_reused_bytes={resume_reused_bytes}");
    println!("peak_memory=N/A (portable collection not attempted)");
    println!();
    println!(
        "scenario\tconfig\trun\tlogical_bytes\twall_ms\tthroughput_mib_s\tdownloaded_bytes\treused_bytes\tserver_requests\tserver_bytes\tverified"
    );

    for run in 1..=options.iterations {
        for &concurrency in &options.file_concurrency {
            let case = FileCase {
                scenario: "single_file",
                case_name: format!("single-c{concurrency}-r{run}"),
                logical_bytes: file_bytes,
                seed: 0,
                expected_digest: file_digest,
                config: config_for_concurrency(concurrency),
                run,
            };
            let measurement = run_full_file_case(&workspace, pattern.clone(), case).await?;
            measurement.print(&format!("connections={concurrency}"));
        }
    }

    for run in 1..=options.iterations {
        let measurement = run_object_batch_case(
            &workspace,
            pattern.clone(),
            options.object_count,
            object_bytes,
            Arc::clone(&object_digests),
            options.object_in_flight,
            run,
        )
        .await?;
        measurement.print(&format!("max_in_flight={}", options.object_in_flight));
    }

    if control_bytes > 0 {
        let control_digest = pattern.digest(0, control_bytes);

        for (policy, label) in [
            (DurabilityPolicy::Durable, "durable"),
            (DurabilityPolicy::Relaxed, "relaxed"),
        ] {
            for run in 1..=options.iterations {
                let resume_verification = match policy {
                    DurabilityPolicy::Durable => ResumeVerificationMode::Fast,
                    DurabilityPolicy::Relaxed => ResumeVerificationMode::Full,
                };
                let config = DownloadConfig {
                    durability: policy,
                    resume_verification,
                    ..config_for_concurrency(options.control_concurrency)
                };
                let config_label = format!(
                    "durability={label};connections={}",
                    options.control_concurrency
                );
                let case = FileCase {
                    scenario: "durability",
                    case_name: format!("durability-{label}-r{run}"),
                    logical_bytes: control_bytes,
                    seed: 0,
                    expected_digest: control_digest,
                    config,
                    run,
                };
                let measurement = run_full_file_case(&workspace, pattern.clone(), case).await?;
                measurement.print(&config_label);
            }
        }

        for piece_bytes in [256 * KIB, MIB, 4 * MIB] {
            let piece_kib = piece_bytes / KIB;
            for run in 1..=options.iterations {
                let config = DownloadConfig {
                    piece_size: fixed_piece_size(piece_bytes),
                    ..config_for_concurrency(options.control_concurrency)
                };
                let config_label = format!(
                    "piece_kib={piece_kib};durability=durable;connections={}",
                    options.control_concurrency
                );
                let case = FileCase {
                    scenario: "piece_size",
                    case_name: format!("piece-{piece_kib}kib-r{run}"),
                    logical_bytes: control_bytes,
                    seed: 0,
                    expected_digest: control_digest,
                    config,
                    run,
                };
                let measurement = run_full_file_case(&workspace, pattern.clone(), case).await?;
                measurement.print(&config_label);
            }
        }

        if resume_reused_bytes > 0 {
            for run in 1..=options.iterations {
                let seed = create_resume_seed(
                    &workspace,
                    pattern.clone(),
                    control_bytes,
                    resume_reused_bytes,
                    options.control_concurrency,
                    control_digest,
                    run,
                )
                .await?;

                for (mode, label) in [
                    (ResumeVerificationMode::Fast, "fast"),
                    (ResumeVerificationMode::Full, "full"),
                ] {
                    let case = ResumeCase {
                        seed: &seed,
                        logical_bytes: control_bytes,
                        reused_bytes: resume_reused_bytes,
                        expected_digest: control_digest,
                        mode,
                        label,
                        concurrency: options.control_concurrency,
                        run,
                    };
                    let measurement = run_resume_case(&workspace, pattern.clone(), case).await?;
                    let config_label =
                        format!("resume={label};connections={}", options.control_concurrency);
                    measurement.print(&config_label);
                }
            }
        }
    }

    if options.keep_temp {
        println!();
        println!("# preserved temporary root: {}", workspace.root.display());
    }
    Ok(())
}

struct FileCase {
    scenario: &'static str,
    case_name: String,
    logical_bytes: u64,
    seed: u64,
    expected_digest: Blake3Digest,
    config: DownloadConfig,
    run: usize,
}
async fn run_full_file_case(
    workspace: &Workspace,
    pattern: PatternGenerator,
    case: FileCase,
) -> BenchResult<Measurement> {
    let dir = workspace.case_dir(&case.case_name)?;
    let part = dir.path().join("download.part");
    let destination = dir.path().join("download.bin");
    let journal = journal_path(&part);

    let server = BenchServer::start(
        pattern,
        Route::Single {
            size: case.logical_bytes,
            seed: case.seed,
        },
        None,
    )
    .await?;
    let downloader = make_downloader(server.addr(), case.config)?;
    let request = FileDownloadRequest::new(
        [server.url(SINGLE_PATH)?],
        part.clone(),
        destination.clone(),
    )
    .with_expected_digest(case.expected_digest);
    let control = ControlToken::new();
    let progress = ProgressTracker::new();

    let started = Instant::now();
    let report = timeout(
        DOWNLOAD_TIMEOUT,
        downloader.download_file(&request, &control, &progress),
    )
    .await
    .map_err(|_| invalid_input("file download timed out"))??;
    let wall = started.elapsed();
    let metrics = server.metrics();

    verify_file_download(
        &destination,
        &report,
        ExpectedReport {
            total_bytes: case.logical_bytes,
            downloaded_bytes: case.logical_bytes,
            reused_bytes: 0,
            digest: case.expected_digest,
        },
    )?;
    verify_full_file_metrics(metrics, case.logical_bytes)?;
    verify_cleanup(&part, &journal)?;
    server.shutdown().await?;

    Ok(Measurement {
        scenario: case.scenario,
        logical_bytes: case.logical_bytes,
        wall,
        downloaded_bytes: report.downloaded_bytes,
        reused_bytes: report.reused_bytes,
        server_requests: metrics.requests,
        server_bytes: metrics.bytes_served,
        run: case.run,
    })
}

struct ObjectVerifyingConsumer {
    expected: Arc<[Blake3Digest]>,
    object_size: u64,
}

impl ObjectConsumer for ObjectVerifyingConsumer {
    fn consume(
        &self,
        index: usize,
        bytes: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<(), DownloadError>> + Send + '_>> {
        let expected = self.expected.get(index).copied();
        let object_size = self.object_size;
        Box::pin(async move {
            let Some(expected) = expected else {
                return Err(DownloadError::new(
                    DownloadErrorKind::Input,
                    "benchmark_object_index_out_of_range",
                ));
            };
            let actual_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            if actual_size != object_size {
                return Err(DownloadError::new(
                    DownloadErrorKind::Integrity,
                    "benchmark_object_length_mismatch",
                ));
            }
            if hash_bytes(&bytes) != expected {
                return Err(DownloadError::new(
                    DownloadErrorKind::Integrity,
                    "benchmark_object_digest_mismatch",
                ));
            }
            Ok(())
        })
    }
}

async fn run_object_batch_case(
    workspace: &Workspace,
    pattern: PatternGenerator,
    object_count: usize,
    object_size: u64,
    expected: Arc<[Blake3Digest]>,
    max_in_flight: usize,
    run: usize,
) -> BenchResult<Measurement> {
    let _dir = workspace.case_dir(&format!("objects-r{run}"))?;
    let server = BenchServer::start(
        pattern,
        Route::Objects {
            count: object_count,
            object_size,
        },
        None,
    )
    .await?;
    let downloader = make_downloader(server.addr(), DownloadConfig::default())?;

    let mut specs = Vec::with_capacity(object_count);
    for index in 0..object_count {
        specs.push(HttpObjectSpec::new(
            server.url(&format!("{OBJECT_PREFIX}{index}"))?,
            HeaderMap::new(),
            object_size,
        )?);
    }

    let consumer = ObjectVerifyingConsumer {
        expected: Arc::clone(&expected),
        object_size,
    };
    let control = ControlToken::new();
    let progress = ProgressTracker::new();
    let options = ObjectBatchOptions { max_in_flight };

    let started = Instant::now();
    let report = timeout(
        DOWNLOAD_TIMEOUT,
        downloader.download_objects(specs, consumer, options, &control, &progress),
    )
    .await
    .map_err(|_| invalid_input("object batch timed out"))??;
    let wall = started.elapsed();
    let metrics = server.metrics();
    let count_u64 =
        u64::try_from(object_count).map_err(|_| invalid_input("--object-count overflows u64"))?;
    let total_bytes = object_size
        .checked_mul(count_u64)
        .ok_or_else(|| invalid_input("object batch byte count overflow"))?;

    check(
        report.completed_objects == object_count,
        "object batch completed object count mismatch",
    )?;
    check(
        report.completed_bytes == total_bytes,
        "object batch completed byte count mismatch",
    )?;
    let progress = progress.snapshot();
    check(
        progress.stage == ProgressStage::Completed,
        "object batch did not reach Completed stage",
    )?;
    check(
        progress.active_connections == 0,
        "object batch left active connections",
    )?;
    check(
        progress.completed_bytes == total_bytes,
        "object batch progress byte count mismatch",
    )?;
    check(
        metrics.requests == count_u64,
        "object batch request count mismatch",
    )?;
    check(
        metrics.get_requests == count_u64,
        "object batch GET count mismatch",
    )?;
    check(
        metrics.head_requests == 0,
        "object batch sent an unexpected HEAD request",
    )?;
    check(
        metrics.status_200 == count_u64,
        "object batch did not receive only 200 responses",
    )?;
    check(
        metrics.bytes_served == total_bytes,
        "object batch server byte count mismatch",
    )?;
    check(
        metrics.max_active >= 1 && metrics.max_active <= max_in_flight,
        "object batch server concurrency was outside the configured bound",
    )?;
    server.shutdown().await?;

    Ok(Measurement {
        scenario: "object_batch",
        logical_bytes: total_bytes,
        wall,
        downloaded_bytes: report.completed_bytes,
        reused_bytes: 0,
        server_requests: metrics.requests,
        server_bytes: metrics.bytes_served,
        run,
    })
}
async fn create_resume_seed(
    workspace: &Workspace,
    pattern: PatternGenerator,
    logical_bytes: u64,
    reused_bytes: u64,
    concurrency: usize,
    expected_digest: Blake3Digest,
    run: usize,
) -> BenchResult<ResumeSeed> {
    let dir = workspace.case_dir(&format!("resume-seed-r{run}"))?;
    let part = dir.path().join("download.part");
    let destination = dir.path().join("download.bin");
    let journal = journal_path(&part);
    let allowed_segments = usize::try_from(reused_bytes / MIB)
        .map_err(|_| invalid_input("resume seed segment count overflows usize"))?;
    let gate = Arc::new(ResponseGate::new(allowed_segments));

    let server = BenchServer::start(
        pattern,
        Route::Single {
            size: logical_bytes,
            seed: 0,
        },
        Some(gate),
    )
    .await?;
    let downloader = make_downloader(server.addr(), config_for_concurrency(concurrency))?;
    let request = FileDownloadRequest::new(
        [server.url(SINGLE_PATH)?],
        part.clone(),
        destination.clone(),
    )
    .with_expected_digest(expected_digest);
    let control = ControlToken::new();
    let progress = ProgressTracker::new();

    let task = tokio::spawn({
        let downloader = downloader.clone();
        let request = request.clone();
        let control = control.clone();
        let progress = progress.clone();
        async move {
            downloader
                .download_file(&request, &control, &progress)
                .await
        }
    });

    wait_for_completed(&progress, reused_bytes).await?;
    check(
        control.cancel(),
        "resume seed completed before cancellation",
    )?;

    let joined = timeout(DOWNLOAD_TIMEOUT, task)
        .await
        .map_err(|_| invalid_input("cancelled resume seed timed out"))??;
    match joined {
        Err(error) if error.kind() == DownloadErrorKind::Cancelled => {}
        Err(error) => {
            return Err(invalid_input(format!("resume seed failed: {error}")).into());
        }
        Ok(_) => return Err(invalid_input("resume seed completed unexpectedly").into()),
    }

    let metrics = server.metrics();
    let expected_served = reused_bytes
        .checked_add(1)
        .ok_or_else(|| invalid_input("resume seed byte count overflow"))?;
    check(
        metrics.bytes_served == expected_served,
        format!(
            "resume seed server served {} bytes, expected {expected_served}",
            metrics.bytes_served
        ),
    )?;
    server.shutdown().await?;

    check(part.is_file(), "resume seed part file is missing")?;
    check(journal.is_file(), "resume seed journal is missing")?;
    check(
        !destination.exists(),
        "resume seed unexpectedly published a destination",
    )?;

    Ok(ResumeSeed {
        _dir: dir,
        part,
        journal,
    })
}

struct ResumeCase<'a> {
    seed: &'a ResumeSeed,
    logical_bytes: u64,
    reused_bytes: u64,
    expected_digest: Blake3Digest,
    mode: ResumeVerificationMode,
    label: &'a str,
    concurrency: usize,
    run: usize,
}

async fn run_resume_case(
    workspace: &Workspace,
    pattern: PatternGenerator,
    case: ResumeCase<'_>,
) -> BenchResult<Measurement> {
    let dir = workspace.case_dir(&format!("resume-{}-r{}", case.label, case.run))?;
    let part = dir.path().join("download.part");
    let destination = dir.path().join("download.bin");
    let journal = journal_path(&part);
    fs::copy(&case.seed.part, &part)?;
    fs::copy(&case.seed.journal, &journal)?;

    let server = BenchServer::start(
        pattern,
        Route::Single {
            size: case.logical_bytes,
            seed: 0,
        },
        None,
    )
    .await?;
    let config = DownloadConfig {
        resume_verification: case.mode,
        ..config_for_concurrency(case.concurrency)
    };
    let downloader = make_downloader(server.addr(), config)?;
    let request = FileDownloadRequest::new(
        [server.url(SINGLE_PATH)?],
        part.clone(),
        destination.clone(),
    )
    .with_expected_digest(case.expected_digest);
    let control = ControlToken::new();
    let progress = ProgressTracker::new();

    let started = Instant::now();
    let report = timeout(
        DOWNLOAD_TIMEOUT,
        downloader.download_file(&request, &control, &progress),
    )
    .await
    .map_err(|_| invalid_input("resume download timed out"))??;
    let wall = started.elapsed();
    let metrics = server.metrics();
    let remaining_bytes = case
        .logical_bytes
        .checked_sub(case.reused_bytes)
        .ok_or_else(|| invalid_input("reused bytes exceed logical size"))?;

    verify_file_download(
        &destination,
        &report,
        ExpectedReport {
            total_bytes: case.logical_bytes,
            downloaded_bytes: remaining_bytes,
            reused_bytes: case.reused_bytes,
            digest: case.expected_digest,
        },
    )?;
    verify_full_file_metrics(metrics, remaining_bytes)?;
    verify_cleanup(&part, &journal)?;
    server.shutdown().await?;

    Ok(Measurement {
        scenario: "resume_verification",
        logical_bytes: case.logical_bytes,
        wall,
        downloaded_bytes: report.downloaded_bytes,
        reused_bytes: report.reused_bytes,
        server_requests: metrics.requests,
        server_bytes: metrics.bytes_served,
        run: case.run,
    })
}

async fn wait_for_completed(progress: &ProgressTracker, target: u64) -> BenchResult<()> {
    let mut receiver = progress.subscribe();
    let wait = async {
        loop {
            {
                let snapshot = receiver.borrow_and_update();
                if snapshot.completed_bytes >= target {
                    return Ok(());
                }
                if snapshot.stage == ProgressStage::Failed {
                    return Err(invalid_input("download failed while creating resume seed").into());
                }
            }
            receiver
                .changed()
                .await
                .map_err(|_| invalid_input("progress channel closed"))?;
        }
    };

    match timeout(DOWNLOAD_TIMEOUT, wait).await {
        Ok(result) => result,
        Err(_) => Err(invalid_input("timed out waiting for resume seed progress").into()),
    }
}
