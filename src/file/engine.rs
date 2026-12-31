//! End-to-end single-resource file download engine.
//!
//! [`FileDownloadEngine`] combines resource probing, mirror health tracking,
//! bounded concurrent range transfer, resumable journal checkpoints, verified
//! BLAKE3 hashing, and durable publication. It never starts external programs
//! and never logs URLs, headers, paths, tokens, or validator values.

use std::fmt;
use std::fs::{self, File};
use std::future::poll_fn;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use reqwest::header::{HeaderMap, IF_RANGE, RANGE};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;
use url::Url;

use super::journal::{JournalAppender, JournalLimits, JournalReader};
use super::lock::lock_part_file;
use super::plan::{PlanError, SegmentPlan, SegmentPlanConfig, plan_segments};
use super::probe::{
    ProbeMode, RequestLimiter, ResourceProbe, classify_probe_headers, probe_resource,
};
use super::resume::{ResumeHeader, ResumeRecord, SegmentCheckpoint};
use super::sink::{CommitPolicy, PartFileSink};
use super::space::{FsSpaceProbe, SpaceProbe, ensure_free_space};
use crate::cancel::{ControlToken, OPERATION_CANCELLED};
use crate::config::{DownloadConfig, DurabilityPolicy, PieceSizePolicy, ResumeVerificationMode};
use crate::error::{DownloadError, DownloadErrorKind};
use crate::fetch::RetryingHttpClient;
use crate::http_meta::{
    ByteRange, ResourceValidator, ResourceValidators, validate_partial_response,
};
use crate::progress::{ProgressStage, ProgressTracker};
use crate::retry::{RetryDecision, RetrySchedule};
use crate::source::{SourceHealthPolicy, SourcePool};
use crate::transport::TransportResponse;
use crate::verify::{Blake3Digest, Blake3Verifier, hash_file, verify_digest};

const MAX_SEGMENTS: usize = 16_384;
const HASH_BUFFER_BYTES: usize = 64 * 1024;

/// Transfer strategy selected for a completed download.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileDownloadMode {
    /// Concurrent byte-range transfer with resumable journal checkpoints.
    Range,
    /// One sequential response body without range concurrency.
    SingleStream,
    /// A zero-length resource that required no body transfer.
    Empty,
}

/// A validated description of one file download.
///
/// `sources` contains candidate mirror URLs. `part_path` is the resumable
/// partial file and the journal is stored beside it by appending `.journal` to
/// the complete file name. `destination_path` is published only after complete
/// length and BLAKE3 verification succeeds.
#[derive(Clone)]
pub struct FileDownloadRequest {
    /// Candidate source URLs. At least one URL is required.
    pub sources: Vec<Url>,
    /// Partial file path. The journal is `<part_path>.journal`.
    pub part_path: PathBuf,
    /// Final output path.
    pub destination_path: PathBuf,
    /// Optional expected BLAKE3-256 digest of the complete file.
    pub expected_digest: Option<Blake3Digest>,
    /// Policy used when publishing the verified partial file.
    pub commit_policy: CommitPolicy,
    /// Optional hard limit on the complete resource length.
    ///
    /// When set, a probed resource whose total length exceeds this value is
    /// rejected before a partial file is created or body bytes are written.
    /// A limit of zero permits only zero-length resources.
    pub max_total_bytes: Option<u64>,
}

impl FileDownloadRequest {
    /// Creates a request that refuses to overwrite an existing destination.
    pub fn new(
        sources: impl IntoIterator<Item = Url>,
        part_path: impl Into<PathBuf>,
        destination_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            sources: sources.into_iter().collect(),
            part_path: part_path.into(),
            destination_path: destination_path.into(),
            expected_digest: None,
            commit_policy: CommitPolicy::RefuseOverwrite,
            max_total_bytes: None,
        }
    }

    /// Sets the expected whole-file BLAKE3 digest.
    #[must_use]
    pub const fn with_expected_digest(mut self, digest: Blake3Digest) -> Self {
        self.expected_digest = Some(digest);
        self
    }

    /// Sets the publication overwrite policy.
    #[must_use]
    pub const fn with_commit_policy(mut self, policy: CommitPolicy) -> Self {
        self.commit_policy = policy;
        self
    }

    /// Sets the hard upper bound on the complete resource length in bytes.
    ///
    /// The bound is checked after metadata probing and before opening the
    /// partial file. A value of zero permits only a zero-length resource.
    /// An oversized resource fails with [`DownloadErrorKind::Validation`] and
    /// reason code `total_length_limit_exceeded`.
    #[must_use]
    pub const fn with_max_total_bytes(mut self, max_total_bytes: u64) -> Self {
        self.max_total_bytes = Some(max_total_bytes);
        self
    }

    /// Returns the sibling journal path for this request.
    #[must_use]
    pub fn journal_path(&self) -> PathBuf {
        journal_path_for(&self.part_path)
    }

    fn validate(&self) -> Result<(), DownloadError> {
        if self.sources.is_empty() {
            return Err(input_error("no_sources"));
        }
        if self.part_path.as_os_str().is_empty() {
            return Err(input_error("empty_part_path"));
        }
        if self.destination_path.as_os_str().is_empty() {
            return Err(input_error("empty_destination_path"));
        }
        if self.part_path == self.destination_path {
            return Err(validation_error("destination_same_as_part"));
        }
        if self.journal_path() == self.destination_path {
            return Err(validation_error("destination_conflicts_with_journal"));
        }
        Ok(())
    }
}

impl fmt::Debug for FileDownloadRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FileDownloadRequest")
            .field("source_count", &self.sources.len())
            .field("has_expected_digest", &self.expected_digest.is_some())
            .field("commit_policy", &self.commit_policy)
            .field("max_total_bytes", &self.max_total_bytes)
            .finish_non_exhaustive()
    }
}

/// Summary of a verified and published file download.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileDownloadReport {
    /// Transfer strategy used for the operation.
    pub mode: FileDownloadMode,
    /// Complete resource length in bytes.
    pub total_bytes: u64,
    /// Bytes accepted into the partial file during this operation.
    ///
    /// Retransmitted bytes that were discarded after an interrupted attempt
    /// are not included.
    pub downloaded_bytes: u64,
    /// Bytes reused from verified journal checkpoints during this operation.
    pub reused_bytes: u64,
    /// BLAKE3-256 digest of the published file.
    pub digest: Blake3Digest,
}

/// Reusable download engine with shared connection and policy state.
///
/// Clones share the engine-wide connection limit and origin limiters. Each
/// call to [`download`](Self::download) uses its own partial-file lock,
/// journal, progress tracker subscription, and per-download connection limit.
///
/// A single-stream response with no known `Content-Length` is rejected with
/// [`DownloadErrorKind::Unsupported`] and reason code
/// `unknown_total_single_stream`; the engine never buffers an unbounded body.
/// When [`FileDownloadRequest::max_total_bytes`] is set, a probed resource above
/// that length is rejected before the partial file is opened or body bytes move.
#[derive(Clone)]
pub struct FileDownloadEngine {
    client: RetryingHttpClient,
    config: DownloadConfig,
    space_probe: Arc<dyn SpaceProbe + Send + Sync>,
    limiter: Arc<RequestLimiter>,
}

impl FileDownloadEngine {
    /// Creates an engine using the filesystem space probe.
    ///
    /// # Errors
    ///
    /// Returns the configuration validation error when `config` is invalid.
    pub fn new(client: RetryingHttpClient, config: DownloadConfig) -> Result<Self, DownloadError> {
        Self::with_space_probe(client, config, FsSpaceProbe)
    }

    /// Creates an engine with a caller-supplied [`SpaceProbe`].
    ///
    /// This constructor is useful for deterministic preflight tests and for
    /// applications that query volume capacity through another subsystem.
    ///
    /// # Errors
    ///
    /// Returns the configuration validation error when `config` is invalid.
    pub fn with_space_probe<P>(
        client: RetryingHttpClient,
        config: DownloadConfig,
        space_probe: P,
    ) -> Result<Self, DownloadError>
    where
        P: SpaceProbe + Send + Sync + 'static,
    {
        config.validate()?;
        let limiter = Arc::new(RequestLimiter::new(
            config.connection_limits.max_total,
            config.connection_limits.max_per_origin,
        ));
        Ok(Self {
            client,
            config,
            space_probe: Arc::new(space_probe),
            limiter,
        })
    }

    /// Downloads, verifies, and publishes one file.
    ///
    /// The engine probes every supplied source, rejects conflicting mirror
    /// metadata, preflights free space, resumes verified journal checkpoints,
    /// verifies BLAKE3 before publication, and removes the journal only after a
    /// successful commit. Cancellation and transfer failures preserve the
    /// partial file and valid journal for a later attempt.
    ///
    /// `progress` should be scoped to this operation; its monotonic counters are
    /// not reset by the engine.
    pub async fn download(
        &self,
        request: &FileDownloadRequest,
        control: &ControlToken,
        progress: &ProgressTracker,
    ) -> Result<FileDownloadReport, DownloadError> {
        let result = self.download_inner(request, control, progress).await;
        match &result {
            Ok(_) => {
                progress.set_stage(ProgressStage::Completed);
            }
            Err(_) => {
                progress.set_active_connections(0);
                progress.set_stage(ProgressStage::Failed);
            }
        }
        result
    }

    async fn download_inner(
        &self,
        request: &FileDownloadRequest,
        control: &ControlToken,
        progress: &ProgressTracker,
    ) -> Result<FileDownloadReport, DownloadError> {
        request.validate()?;
        progress.set_stage(ProgressStage::Probing);
        progress.set_total_bytes(0);

        let per_download = Arc::new(Semaphore::new(
            self.config.connection_limits.max_per_download,
        ));
        let probe = probe_resource(
            &self.client,
            &self.limiter,
            &per_download,
            &request.sources,
            control,
            progress,
        )
        .await?;
        let ResourceProbe {
            mode,
            validators,
            source_indices,
        } = probe;
        let sources = select_sources(&request.sources, &source_indices)?;

        match mode {
            ProbeMode::Range {
                total_len,
                validator,
            } => {
                enforce_max_total_bytes(request, total_len)?;
                progress.set_total_bytes(total_len);
                self.download_range(request, total_len, validator, sources, control, progress)
                    .await
            }
            ProbeMode::SingleStream {
                total_len: Some(total_len),
            } => {
                enforce_max_total_bytes(request, total_len)?;
                progress.set_total_bytes(total_len);
                self.download_single_stream(
                    request, total_len, validators, sources, control, progress,
                )
                .await
            }
            ProbeMode::SingleStream { total_len: None } => Err(DownloadError::new(
                DownloadErrorKind::Unsupported,
                "unknown_total_single_stream",
            )),
            ProbeMode::Empty => {
                enforce_max_total_bytes(request, 0)?;
                self.download_empty(request, control, progress).await
            }
        }
    }

    async fn download_range(
        &self,
        request: &FileDownloadRequest,
        total_len: u64,
        validator: ResourceValidator,
        sources: Vec<Url>,
        control: &ControlToken,
        progress: &ProgressTracker,
    ) -> Result<FileDownloadReport, DownloadError> {
        let plan = build_plan(total_len, &self.config.piece_size)?;
        let plan_digest = segment_plan_digest(&plan);
        let source_identity = validator_identity(&validator);
        let header = ResumeHeader {
            total_len,
            source_identity: Some(source_identity),
            expected_file_digest: request.expected_digest,
            segment_plan_digest: plan_digest,
        };
        let journal_path = request.journal_path();

        let sink = Arc::new(PartFileSink::open(
            &request.part_path,
            total_len,
            self.config.durability,
        )?);
        let physical_len = spawn_io({
            let sink = Arc::clone(&sink);
            move || sink.len()
        })
        .await?;

        let rehash_completed = !matches!(
            self.config.resume_verification,
            ResumeVerificationMode::Fast
        ) || request.expected_digest.is_none();
        let recovery = spawn_io({
            let journal_path = journal_path.clone();
            let part_path = request.part_path.clone();
            let plan = plan.clone();
            move || {
                recover_resume_state(
                    &journal_path,
                    &part_path,
                    physical_len,
                    &plan,
                    &header,
                    rehash_completed,
                )
            }
        })
        .await?;

        let reused_bytes = recovery.reused_bytes();
        let remaining_bytes = total_len
            .checked_sub(reused_bytes)
            .ok_or_else(|| integrity_error("reused_bytes_exceed_part"))?;
        ensure_free_space(
            self.space_probe.as_ref(),
            &request.part_path,
            remaining_bytes,
            &self.config.disk_reserve,
        )?;

        if physical_len > total_len {
            spawn_io({
                let sink = Arc::clone(&sink);
                move || sink.set_len(0)
            })
            .await?;
        }

        let appender = spawn_io({
            let journal_path = journal_path.clone();
            let recovery = recovery.clone();
            let durability = self.config.durability;
            move || initialize_journal(&journal_path, &recovery, header, durability)
        })
        .await?;
        progress.set_completed_bytes(reused_bytes);

        let remaining_indices: Vec<usize> = recovery
            .valid
            .iter()
            .enumerate()
            .filter_map(|(index, checkpoint)| checkpoint.is_none().then_some(index))
            .collect();
        let journal = Arc::new(Mutex::new(appender));

        progress.set_stage(ProgressStage::Downloading);
        if !remaining_indices.is_empty() {
            let pool = Arc::new(SourcePool::new(
                SourceHealthPolicy::default(),
                sources.len(),
            )?);
            let shared = RangeShared {
                client: self.client.clone(),
                config: self.config.clone(),
                plan: Arc::new(plan),
                validator,
                sources: Arc::new(sources),
                pool,
                sink: Arc::clone(&sink),
                journal: Arc::clone(&journal),
                progress: progress.clone(),
                control: control.clone(),
                limiter: Arc::clone(&self.limiter),
                per_download: Arc::new(Semaphore::new(
                    self.config.connection_limits.max_per_download,
                )),
            };
            run_range_workers(shared, remaining_indices).await?;
        }
        drop(journal);

        progress.set_stage(ProgressStage::Verifying);
        let actual_len = spawn_io({
            let sink = Arc::clone(&sink);
            move || sink.len()
        })
        .await?;
        if actual_len != total_len {
            return Err(storage_error("part_length_mismatch"));
        }

        let digest = spawn_io({
            let part_path = request.part_path.clone();
            move || hash_file(part_path)
        })
        .await?;
        if let Some(expected) = request.expected_digest {
            if let Err(error) = verify_digest(digest, expected) {
                let reset_path = journal_path.clone();
                let durability = self.config.durability;
                let _ =
                    spawn_io(move || reset_journal_header(&reset_path, &header, durability)).await;
                drop(sink);
                return Err(error);
            }
        }

        progress.set_stage(ProgressStage::Committing);
        let sink = Arc::try_unwrap(sink).map_err(|_| internal_error("sink_still_shared"))?;
        sink.commit_with_policy(&request.destination_path, request.commit_policy)?;
        cleanup_journal(&request.part_path, journal_path).await;

        Ok(FileDownloadReport {
            mode: FileDownloadMode::Range,
            total_bytes: total_len,
            downloaded_bytes: remaining_bytes,
            reused_bytes,
            digest,
        })
    }

    async fn download_single_stream(
        &self,
        request: &FileDownloadRequest,
        total_len: u64,
        validators: ResourceValidators,
        sources: Vec<Url>,
        control: &ControlToken,
        progress: &ProgressTracker,
    ) -> Result<FileDownloadReport, DownloadError> {
        ensure_free_space(
            self.space_probe.as_ref(),
            &request.part_path,
            total_len,
            &self.config.disk_reserve,
        )?;
        let sink = Arc::new(PartFileSink::open(
            &request.part_path,
            total_len,
            self.config.durability,
        )?);
        let sources = Arc::new(sources);
        let pool = SourcePool::new(SourceHealthPolicy::default(), sources.len())?;
        let per_download = Arc::new(Semaphore::new(1));
        let mut schedule = RetrySchedule::new(self.config.retry)?;
        let mut last_source = None;
        let mut last_error = None;

        progress.set_stage(ProgressStage::Downloading);
        let stream_digest = loop {
            control.wait_until_running().await?;
            spawn_io({
                let sink = Arc::clone(&sink);
                move || sink.set_len(0)
            })
            .await?;

            let source_index = match pool.next_source(Instant::now())? {
                Some(index) => index,
                None => {
                    return Err(last_error.unwrap_or_else(|| network_error("sources_unavailable")));
                }
            };
            if last_source.is_some_and(|previous| previous != source_index) {
                progress.record_source_switch();
            }
            last_source = Some(source_index);

            let attempt = fetch_single_stream(&SingleStreamAttempt {
                client: &self.client,
                limiter: &self.limiter,
                per_download: &per_download,
                url: &sources[source_index],
                total_len,
                validators: &validators,
                sink: &sink,
                control,
                progress,
            })
            .await;
            match attempt {
                Ok(digest) => {
                    pool.record_success(source_index, Instant::now())?;
                    break digest;
                }
                Err(FetchFailure::Cancelled(error)) => return Err(error),
                Err(FetchFailure::Fatal(error)) | Err(FetchFailure::Stopped(error)) => {
                    return Err(error);
                }
                Err(FetchFailure::Retryable(error)) => {
                    pool.record_failure(source_index, Instant::now())?;
                    match schedule.record_failure(None, SystemTime::now()) {
                        RetryDecision::Retry { delay } => {
                            progress.record_retry();
                            last_error = Some(error);
                            sleep_with_control(delay, control).await?;
                        }
                        RetryDecision::Exhausted => return Err(error),
                    }
                }
            }
        };

        let actual_len = spawn_io({
            let sink = Arc::clone(&sink);
            move || sink.len()
        })
        .await?;
        if actual_len != total_len {
            return Err(storage_error("part_length_mismatch"));
        }

        progress.set_stage(ProgressStage::Verifying);
        if let Some(expected) = request.expected_digest {
            if let Err(error) = verify_digest(stream_digest, expected) {
                drop(sink);
                return Err(error);
            }
        }

        progress.set_stage(ProgressStage::Committing);
        let sink = Arc::try_unwrap(sink).map_err(|_| internal_error("sink_still_shared"))?;
        sink.commit_with_policy(&request.destination_path, request.commit_policy)?;
        cleanup_journal(&request.part_path, request.journal_path()).await;

        Ok(FileDownloadReport {
            mode: FileDownloadMode::SingleStream,
            total_bytes: total_len,
            downloaded_bytes: total_len,
            reused_bytes: 0,
            digest: stream_digest,
        })
    }

    async fn download_empty(
        &self,
        request: &FileDownloadRequest,
        control: &ControlToken,
        progress: &ProgressTracker,
    ) -> Result<FileDownloadReport, DownloadError> {
        control.wait_until_running().await?;
        ensure_free_space(
            self.space_probe.as_ref(),
            &request.part_path,
            0,
            &self.config.disk_reserve,
        )?;
        progress.set_total_bytes(0);
        progress.set_stage(ProgressStage::Verifying);
        let sink = PartFileSink::open(&request.part_path, 0, self.config.durability)?;
        if sink.len()? != 0 {
            sink.set_len(0)?;
        }
        let part_path = request.part_path.clone();
        let digest = spawn_io(move || hash_file(part_path)).await?;
        if let Some(expected) = request.expected_digest {
            if let Err(error) = verify_digest(digest, expected) {
                drop(sink);
                return Err(error);
            }
        }

        progress.set_stage(ProgressStage::Committing);
        sink.commit_with_policy(&request.destination_path, request.commit_policy)?;
        cleanup_journal(&request.part_path, request.journal_path()).await;

        Ok(FileDownloadReport {
            mode: FileDownloadMode::Empty,
            total_bytes: 0,
            downloaded_bytes: 0,
            reused_bytes: 0,
            digest,
        })
    }
}

#[derive(Clone)]
struct RangeShared {
    client: RetryingHttpClient,
    config: DownloadConfig,
    plan: Arc<SegmentPlan>,
    validator: ResourceValidator,
    sources: Arc<Vec<Url>>,
    pool: Arc<SourcePool>,
    sink: Arc<PartFileSink>,
    journal: Arc<Mutex<JournalAppender>>,
    progress: ProgressTracker,
    control: ControlToken,
    limiter: Arc<RequestLimiter>,
    per_download: Arc<Semaphore>,
}

enum FetchFailure {
    Retryable(DownloadError),
    Fatal(DownloadError),
    Cancelled(DownloadError),
    Stopped(DownloadError),
}

async fn run_range_workers(
    shared: RangeShared,
    remaining: Vec<usize>,
) -> Result<(), DownloadError> {
    let worker_count = shared
        .config
        .connection_limits
        .max_per_download
        .min(remaining.len());
    if worker_count == 0 {
        return Ok(());
    }

    let queue = Arc::new(remaining);
    let cursor = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let mut tasks = JoinSet::new();

    for _ in 0..worker_count {
        let shared = shared.clone();
        let queue = Arc::clone(&queue);
        let cursor = Arc::clone(&cursor);
        let stop = Arc::clone(&stop);
        tasks.spawn(async move { run_range_worker(shared, queue, cursor, stop).await });
    }

    let mut first_error = None;
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                stop.store(true, Ordering::Release);
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
            Err(_) => {
                stop.store(true, Ordering::Release);
                if first_error.is_none() {
                    first_error = Some(internal_error("worker_task_failed"));
                }
            }
        }
    }

    if shared.control.is_cancelled() {
        return Err(operation_cancelled());
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

async fn run_range_worker(
    shared: RangeShared,
    queue: Arc<Vec<usize>>,
    cursor: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) -> Result<(), DownloadError> {
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        shared.control.wait_until_running().await?;
        let position = cursor.fetch_add(1, Ordering::Relaxed);
        let Some(&segment_index) = queue.get(position) else {
            return Ok(());
        };
        if let Err(error) = fetch_segment_with_retries(&shared, segment_index, &stop).await {
            stop.store(true, Ordering::Release);
            return Err(error);
        }
    }
}

async fn fetch_segment_with_retries(
    shared: &RangeShared,
    segment_index: usize,
    stop: &AtomicBool,
) -> Result<(), DownloadError> {
    let segment = shared.plan.segments()[segment_index];
    let byte_range = ByteRange::new(segment.offset(), segment.length())
        .map_err(|_| internal_error("segment_range_invalid"))?;
    let mut schedule = RetrySchedule::new(shared.config.retry)?;
    let mut last_source = None;
    let mut last_error = None;

    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        shared.control.wait_until_running().await?;
        let Some(source_index) = shared.pool.next_source(Instant::now())? else {
            return Err(last_error.unwrap_or_else(|| network_error("sources_unavailable")));
        };
        if last_source.is_some_and(|previous| previous != source_index) {
            shared.progress.record_source_switch();
        }
        last_source = Some(source_index);

        let attempt =
            fetch_segment_once(shared, source_index, segment_index, byte_range, stop).await;
        match attempt {
            Ok(()) => {
                shared.pool.record_success(source_index, Instant::now())?;
                return Ok(());
            }
            Err(FetchFailure::Stopped(_)) => return Ok(()),
            Err(FetchFailure::Cancelled(error)) => return Err(error),
            Err(FetchFailure::Fatal(error)) => return Err(error),
            Err(FetchFailure::Retryable(error)) => {
                shared.pool.record_failure(source_index, Instant::now())?;
                match schedule.record_failure(None, SystemTime::now()) {
                    RetryDecision::Retry { delay } => {
                        shared.progress.record_retry();
                        last_error = Some(error);
                        sleep_with_control(delay, &shared.control).await?;
                    }
                    RetryDecision::Exhausted => return Err(error),
                }
            }
        }
    }
}

async fn fetch_segment_once(
    shared: &RangeShared,
    source_index: usize,
    segment_index: usize,
    byte_range: ByteRange,
    stop: &AtomicBool,
) -> Result<(), FetchFailure> {
    let url = &shared.sources[source_index];
    let _slots = acquire_request_slots(shared, url).await?;
    if stop.load(Ordering::Acquire) {
        return Err(FetchFailure::Stopped(operation_cancelled()));
    }
    shared
        .control
        .wait_until_running()
        .await
        .map_err(FetchFailure::Cancelled)?;

    let _activity = ActiveConnectionGuard::new(shared.progress.clone());
    let mut headers = HeaderMap::new();
    headers.insert(
        RANGE,
        byte_range.to_header_value().map_err(FetchFailure::Fatal)?,
    );
    headers.insert(IF_RANGE, shared.validator.to_header_value());

    let mut response = shared
        .client
        .get(url, headers, u64::MAX, &shared.control)
        .await
        .map_err(classify_request_failure)?;

    if let Err(error) = validate_partial_response(
        response.status(),
        response.headers(),
        byte_range,
        Some(shared.plan.total_len()),
        &shared.validator,
    ) {
        let source_status_failure = error.kind() == DownloadErrorKind::Conflict
            && matches!(
                error.reason_code(),
                "range_not_honored" | "unexpected_partial_status"
            );
        return Err(if source_status_failure {
            FetchFailure::Retryable(error)
        } else {
            FetchFailure::Fatal(error)
        });
    }

    let mut received = 0_u64;
    let mut hasher = Blake3Verifier::new();
    loop {
        if stop.load(Ordering::Acquire) {
            return Err(FetchFailure::Stopped(operation_cancelled()));
        }
        shared
            .control
            .wait_until_running()
            .await
            .map_err(FetchFailure::Cancelled)?;
        let next = next_chunk_or_cancel(&mut response, &shared.control)
            .await
            .map_err(classify_body_failure)?;
        let Some(chunk) = next else {
            break;
        };
        let chunk_len = u64::try_from(chunk.len())
            .map_err(|_| FetchFailure::Fatal(internal_error("chunk_length_overflow")))?;
        let next_received = received
            .checked_add(chunk_len)
            .ok_or_else(|| FetchFailure::Fatal(integrity_error("body_length_mismatch")))?;
        if next_received > byte_range.length() {
            return Err(FetchFailure::Fatal(integrity_error("body_length_mismatch")));
        }

        let offset = byte_range
            .offset()
            .checked_add(received)
            .ok_or_else(|| FetchFailure::Fatal(integrity_error("body_length_mismatch")))?;
        let sink = Arc::clone(&shared.sink);
        let write_chunk = chunk.clone();
        spawn_io(move || sink.write_at(offset, &write_chunk))
            .await
            .map_err(FetchFailure::Fatal)?;
        hasher.update(&chunk);
        received = next_received;
    }

    drop(response);
    drop(_activity);
    drop(_slots);
    if received != byte_range.length() {
        return Err(FetchFailure::Retryable(network_error("body_truncated")));
    }
    if stop.load(Ordering::Acquire) {
        return Err(FetchFailure::Stopped(operation_cancelled()));
    }

    commit_checkpoint(shared, segment_index, byte_range, hasher.finalize(), stop).await?;
    shared.progress.advance_completed_bytes(byte_range.length());
    Ok(())
}

async fn commit_checkpoint(
    shared: &RangeShared,
    segment_index: usize,
    byte_range: ByteRange,
    digest: Blake3Digest,
    stop: &AtomicBool,
) -> Result<(), FetchFailure> {
    let checkpoint = SegmentCheckpoint {
        segment_index: u64::try_from(segment_index)
            .map_err(|_| FetchFailure::Fatal(internal_error("segment_index_overflow")))?,
        offset: byte_range.offset(),
        length: byte_range.length(),
        digest,
    };
    let payload = ResumeRecord::Segment(checkpoint)
        .encode()
        .map_err(FetchFailure::Fatal)?;

    if shared.config.durability == DurabilityPolicy::Durable {
        let sink = Arc::clone(&shared.sink);
        spawn_io(move || sink.sync_data())
            .await
            .map_err(FetchFailure::Fatal)?;
        if stop.load(Ordering::Acquire) {
            return Err(FetchFailure::Stopped(operation_cancelled()));
        }
        let guard = Arc::clone(&shared.journal).lock_owned().await;
        spawn_io(move || {
            let mut appender = guard;
            appender.append_durable(&payload).map(|_| ())
        })
        .await
        .map_err(FetchFailure::Fatal)?;
    } else {
        let guard = Arc::clone(&shared.journal).lock_owned().await;
        spawn_io(move || {
            let mut appender = guard;
            appender.append(&payload).map(|_| ())
        })
        .await
        .map_err(FetchFailure::Fatal)?;
    }
    Ok(())
}

struct SingleStreamAttempt<'a> {
    client: &'a RetryingHttpClient,
    limiter: &'a RequestLimiter,
    per_download: &'a Arc<Semaphore>,
    url: &'a Url,
    total_len: u64,
    validators: &'a ResourceValidators,
    sink: &'a Arc<PartFileSink>,
    control: &'a ControlToken,
    progress: &'a ProgressTracker,
}

async fn fetch_single_stream(
    attempt: &SingleStreamAttempt<'_>,
) -> Result<Blake3Digest, FetchFailure> {
    let client = attempt.client;
    let limiter = attempt.limiter;
    let per_download = attempt.per_download;
    let url = attempt.url;
    let total_len = attempt.total_len;
    let validators = attempt.validators;
    let sink = attempt.sink;
    let control = attempt.control;
    let progress = attempt.progress;
    let _slots = limiter
        .acquire(per_download, url, control)
        .await
        .map_err(classify_request_failure)?;
    control
        .wait_until_running()
        .await
        .map_err(FetchFailure::Cancelled)?;

    let _activity = ActiveConnectionGuard::new(progress.clone());
    let mut response = client
        .get(url, HeaderMap::new(), u64::MAX, control)
        .await
        .map_err(classify_request_failure)?;

    let observation = match classify_probe_headers(response.status(), response.headers()) {
        Ok(observation) => observation,
        Err(error)
            if error.kind() == DownloadErrorKind::Conflict
                && error.reason_code() == "unexpected_probe_status" =>
        {
            return Err(FetchFailure::Retryable(error));
        }
        Err(error) => return Err(FetchFailure::Fatal(error)),
    };

    match observation.mode {
        ProbeMode::SingleStream {
            total_len: Some(observed_len),
        } if observed_len == total_len => {}
        ProbeMode::SingleStream { .. } => {
            return Err(FetchFailure::Fatal(conflict_error("total_length_mismatch")));
        }
        ProbeMode::Range { .. } | ProbeMode::Empty => {
            return Err(FetchFailure::Fatal(conflict_error(
                "single_stream_mode_mismatch",
            )));
        }
    }
    if observation.validators != *validators {
        return Err(FetchFailure::Fatal(conflict_error("validator_mismatch")));
    }

    let mut received = 0_u64;
    let mut hasher = Blake3Verifier::new();
    loop {
        control
            .wait_until_running()
            .await
            .map_err(FetchFailure::Cancelled)?;
        let next = next_chunk_or_cancel(&mut response, control)
            .await
            .map_err(classify_body_failure)?;
        let Some(chunk) = next else {
            break;
        };
        let chunk_len = u64::try_from(chunk.len())
            .map_err(|_| FetchFailure::Fatal(internal_error("chunk_length_overflow")))?;
        let next_received = received
            .checked_add(chunk_len)
            .ok_or_else(|| FetchFailure::Fatal(integrity_error("body_length_mismatch")))?;
        if next_received > total_len {
            return Err(FetchFailure::Fatal(integrity_error("body_length_mismatch")));
        }

        let sink = Arc::clone(sink);
        let write_chunk = chunk.clone();
        spawn_io(move || sink.write_at(received, &write_chunk))
            .await
            .map_err(FetchFailure::Fatal)?;
        hasher.update(&chunk);
        received = next_received;
        progress.set_completed_bytes(received);
    }

    drop(response);
    drop(_activity);
    drop(_slots);
    if received != total_len {
        return Err(FetchFailure::Retryable(network_error("body_truncated")));
    }
    Ok(hasher.finalize())
}

async fn acquire_request_slots(
    shared: &RangeShared,
    url: &Url,
) -> Result<super::probe::RequestPermit, FetchFailure> {
    shared
        .limiter
        .acquire(&shared.per_download, url, &shared.control)
        .await
        .map_err(|error| match error.kind() {
            DownloadErrorKind::Cancelled => FetchFailure::Cancelled(error),
            _ => FetchFailure::Fatal(error),
        })
}

fn classify_request_failure(error: DownloadError) -> FetchFailure {
    match error.kind() {
        DownloadErrorKind::Cancelled => FetchFailure::Cancelled(error),
        DownloadErrorKind::Network | DownloadErrorKind::Timeout => FetchFailure::Retryable(error),
        _ => FetchFailure::Fatal(error),
    }
}

fn classify_body_failure(error: DownloadError) -> FetchFailure {
    match error.kind() {
        DownloadErrorKind::Cancelled => FetchFailure::Cancelled(error),
        DownloadErrorKind::Network | DownloadErrorKind::Timeout => FetchFailure::Retryable(error),
        _ => FetchFailure::Fatal(error),
    }
}

async fn next_chunk_or_cancel(
    response: &mut TransportResponse,
    control: &ControlToken,
) -> Result<Option<Bytes>, DownloadError> {
    let next = response.next_chunk();
    let mut next = pin!(next);
    let mut cancelled = pin!(control.wait_until_cancelled());
    poll_fn(|context| {
        if cancelled.as_mut().poll(context).is_ready() {
            return Poll::Ready(Err(operation_cancelled()));
        }
        next.as_mut().poll(context)
    })
    .await
}

async fn sleep_with_control(delay: Duration, control: &ControlToken) -> Result<(), DownloadError> {
    control.wait_until_running().await?;
    let sleep = tokio::time::sleep(delay);
    let mut sleep = pin!(sleep);
    let mut cancelled = pin!(control.wait_until_cancelled());
    poll_fn(|context| {
        if cancelled.as_mut().poll(context).is_ready() {
            return Poll::Ready(Err(operation_cancelled()));
        }
        match sleep.as_mut().poll(context) {
            Poll::Ready(()) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

struct ActiveConnectionGuard {
    progress: ProgressTracker,
}

impl ActiveConnectionGuard {
    fn new(progress: ProgressTracker) -> Self {
        progress.increment_active_connections();
        Self { progress }
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.progress.decrement_active_connections();
    }
}

fn enforce_max_total_bytes(
    request: &FileDownloadRequest,
    total_len: u64,
) -> Result<(), DownloadError> {
    if request
        .max_total_bytes
        .is_some_and(|max_total_bytes| total_len > max_total_bytes)
    {
        return Err(validation_error("total_length_limit_exceeded"));
    }
    Ok(())
}
fn build_plan(total_len: u64, piece: &PieceSizePolicy) -> Result<SegmentPlan, DownloadError> {
    let config = SegmentPlanConfig {
        target_segment_size: piece.initial_bytes,
        min_segment_size: piece.min_bytes,
        max_segment_size: piece.max_bytes,
        max_segments: MAX_SEGMENTS,
    };
    plan_segments(total_len, &config).map_err(map_plan_error)
}

fn map_plan_error(error: PlanError) -> DownloadError {
    match error {
        PlanError::SegmentLimitExceeded | PlanError::InfeasibleSegmentSizes => {
            DownloadError::new(DownloadErrorKind::Unsupported, "segment_plan_limit")
        }
        PlanError::LengthOverflow => validation_error("segment_plan_overflow"),
        PlanError::AllocationFailed => internal_error("segment_plan_allocation_failed"),
        PlanError::ZeroMinSegmentSize
        | PlanError::TargetBelowMinSegmentSize
        | PlanError::TargetAboveMaxSegmentSize
        | PlanError::ZeroSegmentLimit => validation_error("segment_plan_invalid"),
    }
}

fn segment_plan_digest(plan: &SegmentPlan) -> Blake3Digest {
    let mut hasher = Blake3Verifier::new();
    hasher.update(b"downpour.segment-plan.v1");
    hasher.update(&plan.total_len().to_le_bytes());
    let count = u64::try_from(plan.segment_count()).unwrap_or(u64::MAX);
    hasher.update(&count.to_le_bytes());
    for segment in plan.segments() {
        hasher.update(&segment.offset().to_le_bytes());
        hasher.update(&segment.length().to_le_bytes());
    }
    hasher.finalize()
}

fn validator_identity(validator: &ResourceValidator) -> Blake3Digest {
    let mut hasher = Blake3Verifier::new();
    hasher.update(b"downpour.source-validator.v1");
    match validator {
        ResourceValidator::StrongEtag(etag) => {
            hasher.update(b"etag");
            hasher.update(etag.as_bytes());
        }
        ResourceValidator::LastModified(date) => {
            hasher.update(b"last-modified");
            hasher.update(date.as_bytes());
        }
    }
    hasher.finalize()
}

#[derive(Clone)]
struct RecoveryState {
    valid: Vec<Option<SegmentCheckpoint>>,
    needs_rewrite: bool,
}

impl RecoveryState {
    fn reused_bytes(&self) -> u64 {
        self.valid
            .iter()
            .flatten()
            .fold(0_u64, |total, checkpoint| {
                total.saturating_add(checkpoint.length)
            })
    }
}

fn recover_resume_state(
    journal_path: &Path,
    part_path: &Path,
    physical_len: u64,
    plan: &SegmentPlan,
    header: &ResumeHeader,
    rehash_completed: bool,
) -> Result<RecoveryState, DownloadError> {
    let empty = vec![None; plan.segment_count()];
    if physical_len > plan.total_len() {
        return Ok(RecoveryState {
            valid: empty,
            needs_rewrite: true,
        });
    }

    let reader = JournalReader::new(JournalLimits::default())?;
    let read = match reader.read_path(journal_path) {
        Ok(read) => read,
        Err(error)
            if matches!(
                error.kind(),
                DownloadErrorKind::NotFound | DownloadErrorKind::Validation
            ) =>
        {
            return Ok(RecoveryState {
                valid: empty,
                needs_rewrite: true,
            });
        }
        Err(error) => return Err(error),
    };
    if read.is_empty() {
        return Ok(RecoveryState {
            valid: empty,
            needs_rewrite: true,
        });
    }

    let frames = read.frames();
    let Some(first) = frames.first() else {
        return Ok(RecoveryState {
            valid: empty,
            needs_rewrite: true,
        });
    };
    let Ok(ResumeRecord::Header(found_header)) = ResumeRecord::decode(first.payload()) else {
        return Ok(RecoveryState {
            valid: empty,
            needs_rewrite: true,
        });
    };
    if found_header != *header {
        return Ok(RecoveryState {
            valid: empty,
            needs_rewrite: true,
        });
    }

    let mut valid = vec![None; plan.segment_count()];
    let mut needs_rewrite = false;
    for frame in frames.iter().skip(1) {
        let checkpoint = match ResumeRecord::decode(frame.payload()) {
            Ok(ResumeRecord::Segment(checkpoint)) => checkpoint,
            Ok(ResumeRecord::Header(_)) | Err(_) => {
                return Ok(RecoveryState {
                    valid: vec![None; plan.segment_count()],
                    needs_rewrite: true,
                });
            }
        };
        let Ok(index) = usize::try_from(checkpoint.segment_index) else {
            needs_rewrite = true;
            continue;
        };
        let Some(segment) = plan.segments().get(index) else {
            needs_rewrite = true;
            continue;
        };
        if checkpoint.offset != segment.offset() || checkpoint.length != segment.length() {
            needs_rewrite = true;
            continue;
        }
        if checkpoint.offset.checked_add(checkpoint.length).is_none()
            || checkpoint.offset + checkpoint.length > physical_len
        {
            needs_rewrite = true;
            continue;
        }
        if valid[index].is_some() {
            needs_rewrite = true;
            continue;
        }
        if rehash_completed {
            let actual = hash_part_segment(part_path, checkpoint.offset, checkpoint.length)?;
            if actual != checkpoint.digest {
                needs_rewrite = true;
                continue;
            }
        }
        valid[index] = Some(checkpoint);
    }

    Ok(RecoveryState {
        valid,
        needs_rewrite,
    })
}

fn hash_part_segment(
    part_path: &Path,
    offset: u64,
    length: u64,
) -> Result<Blake3Digest, DownloadError> {
    let mut file = File::open(part_path).map_err(DownloadError::from)?;
    file.seek(SeekFrom::Start(offset))
        .map_err(DownloadError::from)?;
    let mut hasher = Blake3Verifier::new();
    let mut remaining = length;
    let mut buffer = [0_u8; HASH_BUFFER_BYTES];
    while remaining > 0 {
        let want = usize::try_from(remaining.min(HASH_BUFFER_BYTES as u64))
            .map_err(|_| internal_error("hash_buffer_invalid"))?;
        let read = file
            .read(&mut buffer[..want])
            .map_err(DownloadError::from)?;
        if read == 0 {
            return Err(integrity_error("part_data_truncated"));
        }
        hasher.update(&buffer[..read]);
        remaining -= u64::try_from(read).map_err(|_| internal_error("hash_length_invalid"))?;
    }
    Ok(hasher.finalize())
}

fn initialize_journal(
    journal_path: &Path,
    recovery: &RecoveryState,
    header: ResumeHeader,
    durability: DurabilityPolicy,
) -> Result<JournalAppender, DownloadError> {
    if recovery.needs_rewrite {
        reset_journal_with_checkpoints(journal_path, &recovery.valid, header, durability)
    } else {
        JournalAppender::open(journal_path, JournalLimits::default())
    }
}

fn reset_journal_header(
    journal_path: &Path,
    header: &ResumeHeader,
    durability: DurabilityPolicy,
) -> Result<(), DownloadError> {
    let empty = Vec::new();
    let _appender = reset_journal_with_checkpoints(journal_path, &empty, *header, durability)?;
    Ok(())
}

fn reset_journal_with_checkpoints(
    journal_path: &Path,
    checkpoints: &[Option<SegmentCheckpoint>],
    header: ResumeHeader,
    durability: DurabilityPolicy,
) -> Result<JournalAppender, DownloadError> {
    match fs::remove_file(journal_path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(storage_error("journal_reset_failed")),
    }
    let mut appender = JournalAppender::open(journal_path, JournalLimits::default())?;
    let header_payload = ResumeRecord::Header(header).encode()?;
    appender.append(&header_payload)?;
    for checkpoint in checkpoints.iter().flatten() {
        let payload = ResumeRecord::Segment(*checkpoint).encode()?;
        appender.append(&payload)?;
    }
    if durability == DurabilityPolicy::Durable {
        appender.sync_data()?;
    }
    Ok(appender)
}

async fn cleanup_journal(part_path: &Path, journal_path: PathBuf) {
    let part_path = part_path.to_path_buf();
    let _ = spawn_io(move || {
        let Ok(_guard) = lock_part_file(&part_path) else {
            return Ok(());
        };
        remove_journal_file(&journal_path)
    })
    .await;
}

fn remove_journal_file(journal_path: &Path) -> Result<(), DownloadError> {
    match fs::remove_file(journal_path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(storage_error("journal_cleanup_failed")),
    }
}

fn select_sources(
    all_sources: &[Url],
    source_indices: &[usize],
) -> Result<Vec<Url>, DownloadError> {
    let mut selected = Vec::new();
    selected
        .try_reserve_exact(source_indices.len())
        .map_err(|_| internal_error("source_list_allocation_failed"))?;
    for &index in source_indices {
        let Some(source) = all_sources.get(index) else {
            return Err(internal_error("source_index_out_of_range"));
        };
        selected.push(source.clone());
    }
    Ok(selected)
}

fn journal_path_for(part_path: &Path) -> PathBuf {
    let mut value = part_path.as_os_str().to_os_string();
    value.push(".journal");
    PathBuf::from(value)
}

async fn spawn_io<T, F>(operation: F) -> Result<T, DownloadError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, DownloadError> + Send + 'static,
{
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(|_| internal_error("io_worker_join_failed"))?
}

const fn operation_cancelled() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Cancelled, OPERATION_CANCELLED)
}

const fn input_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Input, reason_code)
}

const fn validation_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, reason_code)
}

const fn integrity_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Integrity, reason_code)
}

const fn conflict_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Conflict, reason_code)
}

const fn storage_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Storage, reason_code)
}

const fn network_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Network, reason_code)
}

const fn internal_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Internal, reason_code)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicU64;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{Notify, watch};
    use tokio::task::{JoinHandle, JoinSet};
    use tokio::time::timeout;

    use super::*;
    use crate::config::{ConnectionLimits, DiskReservePolicy, RetryPolicy, TimeoutPolicy};
    use crate::http_meta::ETag;
    use crate::ip_policy::IpAddressPolicy;
    use crate::policy::UrlPolicy;
    use crate::transport::HttpTransport;

    const TEST_WAIT: Duration = Duration::from_secs(5);
    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new() -> Self {
            let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "downpour-engine-{}-{id}-{nonce}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create test directory");
            Self { path }
        }

        fn join(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[derive(Clone, Debug)]
    struct RecordedRequest {
        path: String,
        range: Option<String>,
        if_range: Option<String>,
    }

    #[derive(Clone)]
    enum ReplyBody {
        Full(Vec<u8>),
        Truncated {
            claimed: usize,
            prefix: Vec<u8>,
        },
        NoLength(Vec<u8>),
        Hang {
            claimed: usize,
            prefix: Vec<u8>,
            started: Arc<Notify>,
            release: Arc<Notify>,
        },
        Close,
    }

    #[derive(Clone)]
    struct TestReply {
        status: &'static str,
        headers: Vec<(String, String)>,
        body: ReplyBody,
        delay: Duration,
        label: Option<usize>,
    }

    impl TestReply {
        fn full(status: &'static str, headers: Vec<(String, String)>, body: Vec<u8>) -> Self {
            Self {
                status,
                headers,
                body: ReplyBody::Full(body),
                delay: Duration::ZERO,
                label: None,
            }
        }

        fn truncated(claimed: usize, prefix: Vec<u8>, headers: Vec<(String, String)>) -> Self {
            Self {
                status: "206 Partial Content",
                headers,
                body: ReplyBody::Truncated { claimed, prefix },
                delay: Duration::ZERO,
                label: None,
            }
        }

        fn no_length(body: Vec<u8>, headers: Vec<(String, String)>) -> Self {
            Self {
                status: "200 OK",
                headers,
                body: ReplyBody::NoLength(body),
                delay: Duration::ZERO,
                label: None,
            }
        }

        fn hang(
            claimed: usize,
            prefix: Vec<u8>,
            started: Arc<Notify>,
            release: Arc<Notify>,
            headers: Vec<(String, String)>,
        ) -> Self {
            Self {
                status: "206 Partial Content",
                headers,
                body: ReplyBody::Hang {
                    claimed,
                    prefix,
                    started,
                    release,
                },
                delay: Duration::ZERO,
                label: None,
            }
        }

        fn close() -> Self {
            Self {
                status: "",
                headers: Vec::new(),
                body: ReplyBody::Close,
                delay: Duration::ZERO,
                label: None,
            }
        }

        fn delayed(mut self, delay: Duration) -> Self {
            self.delay = delay;
            self
        }

        fn with_status(mut self, status: &'static str) -> Self {
            self.status = status;
            self
        }

        fn labelled(mut self, label: usize) -> Self {
            self.label = Some(label);
            self
        }
    }

    fn header(name: &str, value: impl Into<String>) -> (String, String) {
        (name.to_owned(), value.into())
    }

    struct TestServer {
        addr: SocketAddr,
        requests: Arc<Mutex<Vec<RecordedRequest>>>,
        completed: Arc<Mutex<Vec<usize>>>,
        max_active: Arc<AtomicUsize>,
        shutdown: watch::Sender<bool>,
        task: Mutex<Option<JoinHandle<()>>>,
    }

    impl TestServer {
        async fn spawn<F>(handler: F) -> Self
        where
            F: Fn(RecordedRequest) -> TestReply + Send + Sync + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind test listener");
            let addr = listener.local_addr().expect("listener address");
            let requests = Arc::new(Mutex::new(Vec::new()));
            let completed = Arc::new(Mutex::new(Vec::new()));
            let max_active = Arc::new(AtomicUsize::new(0));
            let (shutdown, mut shutdown_rx) = watch::channel(false);
            let handler = Arc::new(handler);
            let task_requests = Arc::clone(&requests);
            let task_completed = Arc::clone(&completed);
            let task_active = Arc::clone(&max_active);
            let task_current = Arc::new(AtomicUsize::new(0));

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
                            let Ok((stream, _)) = accepted else { break; };
                            let handler = Arc::clone(&handler);
                            let requests = Arc::clone(&task_requests);
                            let completed = Arc::clone(&task_completed);
                            let active = Arc::clone(&task_active);
                            let current = Arc::clone(&task_current);
                            connections.spawn(async move {
                                handle_connection(
                                    stream, handler, requests, completed, current, active,
                                )
                                .await;
                            });
                        }
                        Some(_) = connections.join_next(), if !connections.is_empty() => {}
                    }
                }
                connections.abort_all();
                while connections.join_next().await.is_some() {}
            });

            Self {
                addr,
                requests,
                completed,
                max_active,
                shutdown,
                task: Mutex::new(Some(task)),
            }
        }

        fn url(&self, path: &str) -> Url {
            Url::parse(&format!("http://{}{}", self.addr, path)).expect("valid loopback URL")
        }

        fn requests(&self) -> Vec<RecordedRequest> {
            self.requests.lock().expect("request log").clone()
        }

        fn completed_labels(&self) -> Vec<usize> {
            self.completed.lock().expect("completion log").clone()
        }

        fn max_active(&self) -> usize {
            self.max_active.load(Ordering::SeqCst)
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            let _ = self.shutdown.send(true);
            if let Some(task) = self.task.lock().expect("server task").take() {
                task.abort();
            }
        }
    }

    struct ActiveConnection {
        active: Arc<AtomicUsize>,
    }

    impl Drop for ActiveConnection {
        fn drop(&mut self) {
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
    }

    async fn handle_connection<F>(
        mut stream: TcpStream,
        handler: Arc<F>,
        requests: Arc<Mutex<Vec<RecordedRequest>>>,
        completed: Arc<Mutex<Vec<usize>>>,
        current_active: Arc<AtomicUsize>,
        max_active: Arc<AtomicUsize>,
    ) where
        F: Fn(RecordedRequest) -> TestReply + Send + Sync + 'static,
    {
        let Some(head) = read_request_head(&mut stream).await else {
            return;
        };
        let request = parse_request(&head);
        requests.lock().expect("request log").push(request.clone());
        let current = current_active.fetch_add(1, Ordering::SeqCst) + 1;
        max_active.fetch_max(current, Ordering::SeqCst);
        let _active = ActiveConnection {
            active: current_active,
        };

        let reply = handler(request);
        if !reply.delay.is_zero() {
            tokio::time::sleep(reply.delay).await;
        }
        if write_reply(&mut stream, &reply).await {
            if let Some(label) = reply.label {
                completed.lock().expect("completion log").push(label);
            }
        }
    }

    async fn read_request_head(stream: &mut TcpStream) -> Option<String> {
        let mut data = Vec::with_capacity(1024);
        let mut buffer = [0_u8; 1024];
        loop {
            let read = timeout(TEST_WAIT, stream.read(&mut buffer))
                .await
                .ok()?
                .ok()?;
            if read == 0 {
                return None;
            }
            data.extend_from_slice(&buffer[..read]);
            if data.len() > 64 * 1024 {
                return None;
            }
            if let Some(index) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                data.truncate(index + 4);
                return String::from_utf8(data).ok();
            }
        }
    }

    fn parse_request(head: &str) -> RecordedRequest {
        let mut lines = head.lines();
        let path = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or("/")
            .split('?')
            .next()
            .unwrap_or("/")
            .to_owned();
        let mut range = None;
        let mut if_range = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.eq_ignore_ascii_case("range") {
                range = Some(value.trim().to_owned());
            } else if name.eq_ignore_ascii_case("if-range") {
                if_range = Some(value.trim().to_owned());
            }
        }
        RecordedRequest {
            path,
            range,
            if_range,
        }
    }

    async fn write_reply(stream: &mut TcpStream, reply: &TestReply) -> bool {
        if matches!(reply.body, ReplyBody::Close) {
            return false;
        }

        let content_length = match &reply.body {
            ReplyBody::Full(body) => Some(body.len()),
            ReplyBody::Truncated { claimed, .. } => Some(*claimed),
            ReplyBody::NoLength(_) => None,
            ReplyBody::Hang { claimed, .. } => Some(*claimed),
            ReplyBody::Close => unreachable!(),
        };
        let mut head = format!("HTTP/1.1 {}\r\n", reply.status);
        for (name, value) in &reply.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        if let Some(length) = content_length {
            head.push_str(&format!("Content-Length: {length}\r\n"));
        }
        head.push_str("Connection: close\r\n\r\n");

        if stream.write_all(head.as_bytes()).await.is_err() {
            return false;
        }
        match &reply.body {
            ReplyBody::Full(body) => {
                let _ = stream.write_all(body).await;
            }
            ReplyBody::Truncated { prefix, .. } => {
                let _ = stream.write_all(prefix).await;
            }
            ReplyBody::NoLength(body) => {
                let _ = stream.write_all(body).await;
            }
            ReplyBody::Hang {
                prefix,
                started,
                release,
                ..
            } => {
                let _ = stream.write_all(prefix).await;
                let _ = stream.flush().await;
                started.notify_one();
                let _ = timeout(TEST_WAIT, release.notified()).await;
            }
            ReplyBody::Close => unreachable!(),
        }
        let _ = stream.flush().await;
        true
    }

    fn parse_range(value: &str) -> Option<(u64, u64)> {
        let rest = value.strip_prefix("bytes=")?;
        let (start, end) = rest.split_once('-')?;
        Some((start.parse().ok()?, end.parse().ok()?))
    }

    fn range_headers(start: usize, end: usize, total: usize, etag: &str) -> Vec<(String, String)> {
        vec![
            header("Content-Range", format!("bytes {start}-{end}/{total}")),
            header("ETag", etag),
            header("Accept-Ranges", "bytes"),
        ]
    }

    fn range_reply(request: &RecordedRequest, data: &[u8], etag: &str) -> TestReply {
        let total = data.len();
        if request
            .if_range
            .as_deref()
            .is_some_and(|value| value != etag)
        {
            return TestReply::full(
                "200 OK",
                vec![header("ETag", etag), header("Accept-Ranges", "bytes")],
                data.to_vec(),
            );
        }
        let Some(range) = request.range.as_deref() else {
            return TestReply::full(
                "200 OK",
                vec![header("ETag", etag), header("Accept-Ranges", "bytes")],
                data.to_vec(),
            );
        };
        let Some((start, requested_end)) = parse_range(range) else {
            return TestReply::full("400 Bad Request", Vec::new(), Vec::new());
        };
        let start = usize::try_from(start).unwrap_or(usize::MAX);
        if start >= total {
            return TestReply::full(
                "416 Range Not Satisfiable",
                vec![
                    header("Content-Range", format!("bytes */{total}")),
                    header("ETag", etag),
                ],
                Vec::new(),
            );
        }
        let end = usize::try_from(requested_end)
            .unwrap_or(usize::MAX)
            .min(total - 1);
        TestReply::full(
            "206 Partial Content",
            range_headers(start, end, total, etag),
            data[start..=end].to_vec(),
        )
    }

    fn fast_config() -> DownloadConfig {
        DownloadConfig {
            connection_limits: ConnectionLimits {
                max_total: 8,
                max_per_download: 3,
                max_per_origin: 3,
            },
            timeouts: TimeoutPolicy {
                connect: Duration::from_secs(1),
                response_headers: Duration::from_secs(2),
                read_idle: Duration::from_secs(2),
            },
            piece_size: PieceSizePolicy {
                min_bytes: 16 * 1024,
                initial_bytes: 16 * 1024,
                max_bytes: 16 * 1024,
            },
            retry: RetryPolicy {
                max_attempts: 3,
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(10),
                jitter_percent: 0,
            },
            disk_reserve: DiskReservePolicy {
                min_free_bytes: 0,
                reserve_percent: 0,
            },
            durability: DurabilityPolicy::Durable,
            resume_verification: ResumeVerificationMode::Fast,
        }
    }

    fn engine_for(servers: &[&TestServer], config: &DownloadConfig) -> FileDownloadEngine {
        engine_with_probe(servers, config, FsSpaceProbe)
    }

    fn engine_with_probe<P>(
        servers: &[&TestServer],
        config: &DownloadConfig,
        probe: P,
    ) -> FileDownloadEngine
    where
        P: SpaceProbe + Send + Sync + 'static,
    {
        let mut builder = UrlPolicy::builder().allow_query(true);
        for server in servers {
            builder = builder
                .allow_loopback_for_tests(&format!("http://{}", server.addr))
                .expect("allow loopback origin");
        }
        let policy = builder.build().expect("build URL policy");
        let transport = HttpTransport::new(
            policy,
            IpAddressPolicy::loopback_for_tests(),
            config.timeouts,
        )
        .expect("build transport");
        let client =
            RetryingHttpClient::new(transport, config.retry).expect("build retrying client");
        FileDownloadEngine::with_space_probe(client, config.clone(), probe)
            .expect("build download engine")
    }

    fn request_for(
        servers: &[&TestServer],
        path: &str,
        dir: &TestDir,
        expected: Option<Blake3Digest>,
    ) -> FileDownloadRequest {
        let sources = servers
            .iter()
            .map(|server| server.url(path))
            .collect::<Vec<_>>();
        let mut request =
            FileDownloadRequest::new(sources, dir.join("download.part"), dir.join("download.bin"));
        request.expected_digest = expected;
        request
    }

    async fn run_download(
        engine: &FileDownloadEngine,
        request: &FileDownloadRequest,
        control: &ControlToken,
        progress: &ProgressTracker,
    ) -> Result<FileDownloadReport, DownloadError> {
        timeout(TEST_WAIT, engine.download(request, control, progress))
            .await
            .expect("download timed out")
    }

    #[tokio::test]
    async fn range_download_uses_concurrent_out_of_order_segments_and_final_digest() {
        let dir = TestDir::new();
        let segment_len = 16 * 1024;
        let data: Vec<u8> = (0..segment_len * 6)
            .map(|index| (index % 251) as u8)
            .collect();
        let expected = hash_file_bytes(&data);
        let payload = data.clone();
        let server = TestServer::spawn(move |request| {
            if request.path != "/range" {
                return TestReply::full("404 Not Found", Vec::new(), Vec::new());
            }
            if request.range.as_deref() == Some("bytes=0-0") {
                return range_reply(&request, &payload, "\"v1\"");
            }
            let Some((start, _)) = request.range.as_deref().and_then(parse_range) else {
                return range_reply(&request, &payload, "\"v1\"");
            };
            let index = usize::try_from(start / segment_len as u64).unwrap_or(0);
            let delays = [60_u64, 30, 5, 20, 1, 40];
            let delay = Duration::from_millis(delays.get(index).copied().unwrap_or(0));
            range_reply(&request, &payload, "\"v1\"")
                .delayed(delay)
                .labelled(index)
        })
        .await;
        let mut config = fast_config();
        config.connection_limits.max_per_download = 4;
        config.connection_limits.max_per_origin = 3;
        let engine = engine_for(&[&server], &config);
        let request = request_for(&[&server], "/range", &dir, Some(expected));
        let control = ControlToken::new();
        let progress = ProgressTracker::new();

        let report = run_download(&engine, &request, &control, &progress)
            .await
            .expect("range download must succeed");

        assert_eq!(report.mode, FileDownloadMode::Range);
        assert_eq!(report.total_bytes, data.len() as u64);
        assert_eq!(report.downloaded_bytes, data.len() as u64);
        assert_eq!(report.reused_bytes, 0);
        assert_eq!(report.digest, expected);
        assert_eq!(fs::read(&request.destination_path).unwrap(), data);
        assert!(!request.part_path.exists());
        assert!(!request.journal_path().exists());
        assert!(server.max_active() >= 2);
        assert!(server.max_active() <= 3);
        let labels = server.completed_labels();
        assert_eq!(labels.len(), 6);
        assert_ne!(labels, (0..6).collect::<Vec<_>>());
        assert_eq!(progress.snapshot().stage, ProgressStage::Completed);
    }

    #[tokio::test]
    async fn single_stream_200_response_falls_back_and_verifies_digest() {
        let dir = TestDir::new();
        let data: Vec<u8> = (0..70_000).map(|index| (index % 239) as u8).collect();
        let expected = hash_file_bytes(&data);
        let payload = data.clone();
        let server = TestServer::spawn(move |_| {
            TestReply::full(
                "200 OK",
                vec![header("ETag", "\"single-v1\"")],
                payload.clone(),
            )
        })
        .await;
        let engine = engine_for(&[&server], &fast_config());
        let request = request_for(&[&server], "/single", &dir, Some(expected));
        let control = ControlToken::new();
        let progress = ProgressTracker::new();

        let report = run_download(&engine, &request, &control, &progress)
            .await
            .expect("single-stream fallback must succeed");

        assert_eq!(report.mode, FileDownloadMode::SingleStream);
        assert_eq!(report.downloaded_bytes, data.len() as u64);
        assert_eq!(report.reused_bytes, 0);
        assert_eq!(report.digest, expected);
        assert_eq!(fs::read(&request.destination_path).unwrap(), data);
        let requests = server.requests();
        assert!(requests.iter().any(|request| request.range.is_none()));
        assert!(
            requests
                .iter()
                .any(|request| request.range.as_deref() == Some("bytes=0-0"))
        );
    }

    #[tokio::test]
    async fn unknown_total_single_stream_is_rejected_without_reading_body() {
        let dir = TestDir::new();
        let data = vec![7_u8; 32 * 1024];
        let server = TestServer::spawn(move |_| {
            TestReply::no_length(data.clone(), vec![header("ETag", "\"unknown\"")])
        })
        .await;
        let engine = engine_for(&[&server], &fast_config());
        let request = request_for(&[&server], "/unknown", &dir, None);
        let control = ControlToken::new();
        let progress = ProgressTracker::new();

        let error = run_download(&engine, &request, &control, &progress)
            .await
            .expect_err("unknown total must be rejected");

        assert_eq!(error.kind(), DownloadErrorKind::Unsupported);
        assert_eq!(error.reason_code(), "unknown_total_single_stream");
        assert!(!request.destination_path.exists());
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn probe_drops_200_body_before_downloading_single_stream() {
        let dir = TestDir::new();
        let data = vec![11_u8; 48 * 1024];
        let expected = hash_file_bytes(&data);
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let probes = Arc::new(AtomicUsize::new(0));
        let payload = data.clone();
        let handler_started = Arc::clone(&started);
        let handler_release = Arc::clone(&release);
        let handler_probes = Arc::clone(&probes);
        let server = TestServer::spawn(move |request| {
            if request.range.as_deref() == Some("bytes=0-0")
                && handler_probes.fetch_add(1, Ordering::SeqCst) == 0
            {
                return TestReply::hang(
                    payload.len(),
                    payload[..1].to_vec(),
                    Arc::clone(&handler_started),
                    Arc::clone(&handler_release),
                    vec![header("ETag", "\"v1\""), header("Accept-Ranges", "none")],
                )
                .with_status("200 OK");
            }
            TestReply::full("200 OK", vec![header("ETag", "\"v1\"")], payload.clone())
        })
        .await;
        let engine = engine_for(&[&server], &fast_config());
        let request = request_for(&[&server], "/stream", &dir, Some(expected));
        let control = ControlToken::new();
        let progress = ProgressTracker::new();

        let report = timeout(TEST_WAIT, engine.download(&request, &control, &progress))
            .await
            .expect("probe must not wait for the 200 body")
            .expect("download must succeed");
        release.notify_one();

        assert_eq!(report.mode, FileDownloadMode::SingleStream);
        assert_eq!(fs::read(&request.destination_path).unwrap(), data);
    }

    #[tokio::test]
    async fn zero_length_resource_commits_an_empty_file() {
        let dir = TestDir::new();
        let payload: Vec<u8> = Vec::new();
        let server =
            TestServer::spawn(move |request| range_reply(&request, &payload, "\"empty-v1\"")).await;
        let engine = engine_for(&[&server], &fast_config());
        let empty_digest = crate::verify::hash_bytes(&[]);
        let request =
            request_for(&[&server], "/empty", &dir, Some(empty_digest)).with_max_total_bytes(0);
        let control = ControlToken::new();
        let progress = ProgressTracker::new();

        let report = run_download(&engine, &request, &control, &progress)
            .await
            .expect("empty resource must succeed");

        assert_eq!(report.mode, FileDownloadMode::Empty);
        assert_eq!(report.total_bytes, 0);
        assert_eq!(report.downloaded_bytes, 0);
        assert_eq!(report.digest, empty_digest);
        assert_eq!(fs::read(&request.destination_path).unwrap(), b"");
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn max_total_bytes_rejects_range_resource_before_part_creation() {
        let dir = TestDir::new();
        let payload = vec![7_u8; 1024];
        let handler_payload = payload.clone();
        let server =
            TestServer::spawn(move |request| range_reply(&request, &handler_payload, "\"v1\""))
                .await;
        let engine = engine_for(&[&server], &fast_config());
        let request = request_for(&[&server], "/large-range", &dir, None).with_max_total_bytes(512);

        let error = run_download(
            &engine,
            &request,
            &ControlToken::new(),
            &ProgressTracker::new(),
        )
        .await
        .expect_err("resource above max_total_bytes must be rejected");

        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "total_length_limit_exceeded");
        assert!(!request.part_path.exists());
        assert!(!request.journal_path().exists());
        assert!(!request.destination_path.exists());
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].range.as_deref(), Some("bytes=0-0"));
    }

    #[tokio::test]
    async fn max_total_bytes_rejects_known_length_single_stream_before_part_creation() {
        let dir = TestDir::new();
        let payload = vec![11_u8; 1024];
        let handler_payload = payload.clone();
        let server = TestServer::spawn(move |_| {
            TestReply::full(
                "200 OK",
                vec![header("ETag", "\"v1\"")],
                handler_payload.clone(),
            )
        })
        .await;
        let engine = engine_for(&[&server], &fast_config());
        let request =
            request_for(&[&server], "/large-stream", &dir, None).with_max_total_bytes(512);

        let error = run_download(
            &engine,
            &request,
            &ControlToken::new(),
            &ProgressTracker::new(),
        )
        .await
        .expect_err("known single-stream length above max_total_bytes must be rejected");

        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "total_length_limit_exceeded");
        assert!(!request.part_path.exists());
        assert!(!request.journal_path().exists());
        assert!(!request.destination_path.exists());
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn max_total_bytes_accepts_the_exact_boundary() {
        let dir = TestDir::new();
        let payload = vec![5_u8; 512];
        let handler_payload = payload.clone();
        let server =
            TestServer::spawn(move |request| range_reply(&request, &handler_payload, "\"v1\""))
                .await;
        let engine = engine_for(&[&server], &fast_config());
        let request = request_for(&[&server], "/exact-limit", &dir, None)
            .with_max_total_bytes(payload.len() as u64);

        let report = run_download(
            &engine,
            &request,
            &ControlToken::new(),
            &ProgressTracker::new(),
        )
        .await
        .expect("a resource equal to max_total_bytes must be accepted");

        assert_eq!(report.total_bytes, payload.len() as u64);
        assert_eq!(fs::read(&request.destination_path).unwrap(), payload);
    }
    #[tokio::test]
    async fn body_read_interruption_is_retried_and_succeeds() {
        let dir = TestDir::new();
        let segment_len = 16 * 1024;
        let data: Vec<u8> = (0..segment_len * 2)
            .map(|index| (index % 199) as u8)
            .collect();
        let expected = hash_file_bytes(&data);
        let attempts = Arc::new(AtomicUsize::new(0));
        let payload = data.clone();
        let handler_attempts = Arc::clone(&attempts);
        let server = TestServer::spawn(move |request| {
            if request.range.as_deref() == Some("bytes=0-0") {
                return range_reply(&request, &payload, "\"v1\"");
            }
            if request.range.as_deref() == Some("bytes=0-16383")
                && handler_attempts.fetch_add(1, Ordering::SeqCst) == 0
            {
                let prefix = payload[..8192].to_vec();
                let headers = range_headers(0, segment_len - 1, payload.len(), "\"v1\"");
                return TestReply::truncated(segment_len, prefix, headers);
            }
            range_reply(&request, &payload, "\"v1\"")
        })
        .await;
        let mut config = fast_config();
        config.connection_limits.max_per_download = 1;
        let engine = engine_for(&[&server], &config);
        let request = request_for(&[&server], "/flaky", &dir, Some(expected));
        let control = ControlToken::new();
        let progress = ProgressTracker::new();

        let report = run_download(&engine, &request, &control, &progress)
            .await
            .expect("interrupted body must be retried");

        assert_eq!(report.mode, FileDownloadMode::Range);
        assert!(attempts.load(Ordering::SeqCst) >= 2);
        assert!(progress.snapshot().retry_count >= 1);
        assert_eq!(fs::read(&request.destination_path).unwrap(), data);
    }

    #[tokio::test]
    async fn mirror_failover_switches_after_body_interruption() {
        let dir = TestDir::new();
        let segment_len = 16 * 1024;
        let data: Vec<u8> = (0..segment_len * 2)
            .map(|index| (index % 197) as u8)
            .collect();
        let expected = hash_file_bytes(&data);
        let payload_a = data.clone();
        let source_a = TestServer::spawn(move |request| {
            if request.range.as_deref() == Some("bytes=0-0") {
                return range_reply(&request, &payload_a, "\"shared\"");
            }
            let Some((start, end)) = request.range.as_deref().and_then(parse_range) else {
                return range_reply(&request, &payload_a, "\"shared\"");
            };
            let start = start as usize;
            let end = end as usize;
            let len = end - start + 1;
            let prefix = payload_a[start..start + len / 2].to_vec();
            TestReply::truncated(
                len,
                prefix,
                range_headers(start, end, payload_a.len(), "\"shared\""),
            )
        })
        .await;
        let payload_b = data.clone();
        let source_b =
            TestServer::spawn(move |request| range_reply(&request, &payload_b, "\"shared\"")).await;
        let mut config = fast_config();
        config.connection_limits.max_per_download = 1;
        let engine = engine_for(&[&source_a, &source_b], &config);
        let request = request_for(&[&source_a, &source_b], "/mirror", &dir, Some(expected));
        let control = ControlToken::new();
        let progress = ProgressTracker::new();

        let report = run_download(&engine, &request, &control, &progress)
            .await
            .expect("second mirror must complete the download");

        assert_eq!(report.mode, FileDownloadMode::Range);
        assert_eq!(fs::read(&request.destination_path).unwrap(), data);
        assert!(progress.snapshot().source_switches >= 1);
        assert!(
            source_a
                .requests()
                .iter()
                .any(|request| request.range.as_deref() != Some("bytes=0-0"))
        );
        assert!(
            source_b
                .requests()
                .iter()
                .any(|request| request.range.as_deref() != Some("bytes=0-0"))
        );
    }

    #[tokio::test]
    async fn mirror_metadata_mismatches_are_conflicts() {
        let dir = TestDir::new();
        let data = vec![5_u8; 32 * 1024];
        let payload_a = data.clone();
        let payload_b = data.clone();
        let validator_a =
            TestServer::spawn(move |request| range_reply(&request, &payload_a, "\"validator-a\""))
                .await;
        let validator_b =
            TestServer::spawn(move |request| range_reply(&request, &payload_b, "\"validator-b\""))
                .await;
        let engine = engine_for(&[&validator_a, &validator_b], &fast_config());
        let request = request_for(&[&validator_a, &validator_b], "/mismatch", &dir, None);
        let error = run_download(
            &engine,
            &request,
            &ControlToken::new(),
            &ProgressTracker::new(),
        )
        .await
        .expect_err("validator mismatch must fail");
        assert_eq!(error.kind(), DownloadErrorKind::Conflict);
        assert_eq!(error.reason_code(), "mirror_validator_mismatch");
        assert!(!request.destination_path.exists());

        let dir_total = TestDir::new();
        let payload_c = vec![5_u8; 32 * 1024];
        let payload_d = vec![5_u8; 48 * 1024];
        let total_a =
            TestServer::spawn(move |request| range_reply(&request, &payload_c, "\"shared\"")).await;
        let total_b =
            TestServer::spawn(move |request| range_reply(&request, &payload_d, "\"shared\"")).await;
        let engine = engine_for(&[&total_a, &total_b], &fast_config());
        let request = request_for(&[&total_a, &total_b], "/total", &dir_total, None);
        let error = run_download(
            &engine,
            &request,
            &ControlToken::new(),
            &ProgressTracker::new(),
        )
        .await
        .expect_err("total mismatch must fail");
        assert_eq!(error.kind(), DownloadErrorKind::Conflict);
        assert_eq!(error.reason_code(), "mirror_total_mismatch");
        assert!(!request.destination_path.exists());
    }

    #[tokio::test]
    async fn fast_resume_reuses_checkpoint_when_whole_file_digest_exists() {
        let dir = TestDir::new();
        let segment_len = 16 * 1024;
        let data: Vec<u8> = (0..segment_len * 2)
            .map(|index| (index % 193) as u8)
            .collect();
        let expected = hash_file_bytes(&data);
        let config = fast_config();
        let request = request_for(
            &[&TestServer::spawn(dummy_reply()).await],
            "/x",
            &dir,
            Some(expected),
        );
        let plan = build_plan(data.len() as u64, &config.piece_size).unwrap();
        let checkpoint = correct_checkpoint(&plan, &data, 0);
        seed_resume_state(
            &request.part_path,
            &request.journal_path(),
            &data[..segment_len],
            &plan,
            b"resume",
            Some(expected),
            &[checkpoint],
        );
        drop(request);

        let payload = data.clone();
        let server =
            TestServer::spawn(move |request| range_reply(&request, &payload, "\"resume\"")).await;
        let engine = engine_for(&[&server], &config);
        let request = request_for(&[&server], "/resume", &dir, Some(expected));
        let control = ControlToken::new();
        let progress = ProgressTracker::new();

        let report = run_download(&engine, &request, &control, &progress)
            .await
            .expect("fast resume must succeed");

        assert_eq!(report.reused_bytes, segment_len as u64);
        assert_eq!(report.downloaded_bytes, segment_len as u64);
        assert_eq!(fs::read(&request.destination_path).unwrap(), data);
        assert!(
            !server
                .requests()
                .iter()
                .any(|request| request.range.as_deref() == Some("bytes=0-16383"))
        );
        assert!(!request.journal_path().exists());
    }

    #[tokio::test]
    async fn resume_without_expected_digest_forces_full_rehash_and_repairs_part() {
        let dir = TestDir::new();
        let segment_len = 16 * 1024;
        let data: Vec<u8> = (0..segment_len * 2)
            .map(|index| (index % 191) as u8)
            .collect();
        let config = fast_config();
        let plan = build_plan(data.len() as u64, &config.piece_size).unwrap();
        let checkpoint = correct_checkpoint(&plan, &data, 0);
        let mut corrupt_part = data[..segment_len].to_vec();
        corrupt_part[0] ^= 0xff;
        let placeholder = TestServer::spawn(dummy_reply()).await;
        let request = request_for(&[&placeholder], "/x", &dir, None);
        seed_resume_state(
            &request.part_path,
            &request.journal_path(),
            &corrupt_part,
            &plan,
            b"resume",
            None,
            &[checkpoint],
        );
        drop(request);
        drop(placeholder);

        let payload = data.clone();
        let server =
            TestServer::spawn(move |request| range_reply(&request, &payload, "\"resume\"")).await;
        let engine = engine_for(&[&server], &config);
        let request = request_for(&[&server], "/resume", &dir, None);
        let control = ControlToken::new();
        let progress = ProgressTracker::new();

        let report = run_download(&engine, &request, &control, &progress)
            .await
            .expect("full rehash resume must succeed");

        assert_eq!(report.reused_bytes, 0);
        assert_eq!(report.downloaded_bytes, data.len() as u64);
        assert_eq!(fs::read(&request.destination_path).unwrap(), data);
        let ranges = server
            .requests()
            .into_iter()
            .filter_map(|request| request.range)
            .collect::<Vec<_>>();
        assert!(ranges.iter().any(|range| range == "bytes=0-16383"));
        assert!(ranges.iter().any(|range| range == "bytes=16384-32767"));
    }

    #[tokio::test]
    async fn truncated_journal_tail_recovers_valid_checkpoint_prefix() {
        let dir = TestDir::new();
        let segment_len = 16 * 1024;
        let data: Vec<u8> = (0..segment_len * 2)
            .map(|index| (index % 189) as u8)
            .collect();
        let expected = hash_file_bytes(&data);
        let config = fast_config();
        let plan = build_plan(data.len() as u64, &config.piece_size).unwrap();
        let checkpoint = correct_checkpoint(&plan, &data, 0);
        let placeholder = TestServer::spawn(dummy_reply()).await;
        let request = request_for(&[&placeholder], "/x", &dir, Some(expected));
        seed_resume_state(
            &request.part_path,
            &request.journal_path(),
            &data[..segment_len],
            &plan,
            b"resume",
            Some(expected),
            &[checkpoint],
        );
        fs::OpenOptions::new()
            .append(true)
            .open(request.journal_path())
            .unwrap()
            .write_all(b"incomplete-tail")
            .unwrap();
        drop(request);
        drop(placeholder);

        let payload = data.clone();
        let server =
            TestServer::spawn(move |request| range_reply(&request, &payload, "\"resume\"")).await;
        let engine = engine_for(&[&server], &config);
        let request = request_for(&[&server], "/resume", &dir, Some(expected));

        let report = run_download(
            &engine,
            &request,
            &ControlToken::new(),
            &ProgressTracker::new(),
        )
        .await
        .expect("damaged tail must not discard the valid prefix");

        assert_eq!(report.reused_bytes, segment_len as u64);
        assert_eq!(fs::read(&request.destination_path).unwrap(), data);
    }

    #[tokio::test]
    async fn invalid_checkpoint_range_is_rewritten_and_redownloaded() {
        let dir = TestDir::new();
        let segment_len = 16 * 1024;
        let data: Vec<u8> = (0..segment_len * 2)
            .map(|index| (index % 187) as u8)
            .collect();
        let expected = hash_file_bytes(&data);
        let config = fast_config();
        let plan = build_plan(data.len() as u64, &config.piece_size).unwrap();
        let bad_checkpoint = SegmentCheckpoint {
            segment_index: 0,
            offset: 1,
            length: segment_len as u64,
            digest: crate::verify::hash_bytes(&data[..segment_len]),
        };
        let placeholder = TestServer::spawn(dummy_reply()).await;
        let request = request_for(&[&placeholder], "/x", &dir, Some(expected));
        seed_resume_state(
            &request.part_path,
            &request.journal_path(),
            &data[..segment_len],
            &plan,
            b"resume",
            Some(expected),
            &[bad_checkpoint],
        );
        drop(request);
        drop(placeholder);

        let payload = data.clone();
        let server =
            TestServer::spawn(move |request| range_reply(&request, &payload, "\"resume\"")).await;
        let engine = engine_for(&[&server], &config);
        let request = request_for(&[&server], "/resume", &dir, Some(expected));

        let report = run_download(
            &engine,
            &request,
            &ControlToken::new(),
            &ProgressTracker::new(),
        )
        .await
        .expect("invalid checkpoint must be ignored safely");

        assert_eq!(report.reused_bytes, 0);
        assert_eq!(fs::read(&request.destination_path).unwrap(), data);
        let ranges = server
            .requests()
            .into_iter()
            .filter_map(|request| request.range)
            .collect::<Vec<_>>();
        assert!(ranges.iter().any(|range| range == "bytes=0-16383"));
        assert!(ranges.iter().any(|range| range == "bytes=16384-32767"));
    }

    #[tokio::test]
    async fn response_range_length_and_validator_failures_are_rejected() {
        let data: Vec<u8> = (0..32 * 1024).map(|index| (index % 181) as u8).collect();

        let dir_range = TestDir::new();
        let payload_range = data.clone();
        let range_server = TestServer::spawn(move |request| {
            if request.range.as_deref() == Some("bytes=0-0") {
                return range_reply(&request, &payload_range, "\"v1\"");
            }
            if let Some((start, end)) = request.range.as_deref().and_then(parse_range) {
                let start = start as usize;
                let end = end as usize;
                let len = end - start + 1;
                return TestReply::full(
                    "206 Partial Content",
                    vec![
                        header(
                            "Content-Range",
                            format!("bytes {}-{}/{}", start + 1, end + 1, payload_range.len()),
                        ),
                        header("ETag", "\"v1\""),
                    ],
                    payload_range[start..start + len].to_vec(),
                );
            }
            range_reply(&request, &payload_range, "\"v1\"")
        })
        .await;
        let mut serial = fast_config();
        serial.connection_limits.max_per_download = 1;
        let engine = engine_for(&[&range_server], &serial);
        let request = request_for(&[&range_server], "/range", &dir_range, None);
        let error = run_download(
            &engine,
            &request,
            &ControlToken::new(),
            &ProgressTracker::new(),
        )
        .await
        .expect_err("wrong content range must fail");
        assert_eq!(error.kind(), DownloadErrorKind::Integrity);
        assert_eq!(error.reason_code(), "content_range_mismatch");
        assert!(!request.destination_path.exists());

        let dir_validator = TestDir::new();
        let payload_validator = data.clone();
        let validator_server = TestServer::spawn(move |request| {
            if request.range.as_deref() == Some("bytes=0-0") {
                return range_reply(&request, &payload_validator, "\"v1\"");
            }
            if let Some((start, end)) = request.range.as_deref().and_then(parse_range) {
                let start = start as usize;
                let end = end as usize;
                return TestReply::full(
                    "206 Partial Content",
                    range_headers(start, end, payload_validator.len(), "\"v2\""),
                    payload_validator[start..=end].to_vec(),
                );
            }
            range_reply(&request, &payload_validator, "\"v1\"")
        })
        .await;
        let engine = engine_for(&[&validator_server], &serial);
        let request = request_for(&[&validator_server], "/validator", &dir_validator, None);
        let error = run_download(
            &engine,
            &request,
            &ControlToken::new(),
            &ProgressTracker::new(),
        )
        .await
        .expect_err("changed validator must fail");
        assert_eq!(error.kind(), DownloadErrorKind::Conflict);
        assert_eq!(error.reason_code(), "validator_mismatch");
        assert!(!request.destination_path.exists());

        let dir_length = TestDir::new();
        let payload_length = data.clone();
        let length_server = TestServer::spawn(move |request| {
            if request.range.as_deref() == Some("bytes=0-0") {
                return range_reply(&request, &payload_length, "\"v1\"");
            }
            if let Some((start, end)) = request.range.as_deref().and_then(parse_range) {
                let start = start as usize;
                let end = end as usize;
                let len = end - start + 1;
                return TestReply::truncated(
                    len - 1,
                    payload_length[start..=end].to_vec(),
                    range_headers(start, end, payload_length.len(), "\"v1\""),
                );
            }
            range_reply(&request, &payload_length, "\"v1\"")
        })
        .await;
        let engine = engine_for(&[&length_server], &serial);
        let request = request_for(&[&length_server], "/length", &dir_length, None);
        let error = run_download(
            &engine,
            &request,
            &ControlToken::new(),
            &ProgressTracker::new(),
        )
        .await
        .expect_err("mismatched content length must fail");
        assert_eq!(error.kind(), DownloadErrorKind::Integrity);
        assert_eq!(error.reason_code(), "content_length_mismatch");
        assert!(!request.destination_path.exists());
    }

    #[tokio::test]
    async fn disk_space_preflight_failure_stops_before_transfer() {
        let dir = TestDir::new();
        let data = vec![9_u8; 32 * 1024];
        let payload = data.clone();
        let server =
            TestServer::spawn(move |request| range_reply(&request, &payload, "\"v1\"")).await;
        let mut config = fast_config();
        config.disk_reserve.min_free_bytes = 1024;
        let engine = engine_with_probe(&[&server], &config, FixedSpaceProbe(0));
        let request = request_for(&[&server], "/space", &dir, None);

        let error = run_download(
            &engine,
            &request,
            &ControlToken::new(),
            &ProgressTracker::new(),
        )
        .await
        .expect_err("disk preflight must fail");

        assert_eq!(error.kind(), DownloadErrorKind::Storage);
        assert_eq!(error.reason_code(), "insufficient_disk_space");
        assert!(!request.destination_path.exists());
        assert!(!request.journal_path().exists());
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].range.as_deref(), Some("bytes=0-0"));
    }

    #[tokio::test]
    async fn cancellation_joins_workers_and_preserves_resume_state() {
        let dir = TestDir::new();
        let segment_len = 16 * 1024;
        let data = vec![13_u8; segment_len * 2];
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let payload = data.clone();
        let handler_started = Arc::clone(&started);
        let handler_release = Arc::clone(&release);
        let server = TestServer::spawn(move |request| {
            if request.range.as_deref() == Some("bytes=0-0") {
                return range_reply(&request, &payload, "\"v1\"");
            }
            let Some((start, end)) = request.range.as_deref().and_then(parse_range) else {
                return range_reply(&request, &payload, "\"v1\"");
            };
            let start = start as usize;
            let end = end as usize;
            let len = end - start + 1;
            TestReply::hang(
                len,
                payload[start..start + len / 2].to_vec(),
                Arc::clone(&handler_started),
                Arc::clone(&handler_release),
                range_headers(start, end, payload.len(), "\"v1\""),
            )
        })
        .await;
        let mut config = fast_config();
        config.connection_limits.max_per_download = 1;
        let engine = engine_for(&[&server], &config);
        let request = request_for(&[&server], "/cancel", &dir, None);
        let control = ControlToken::new();
        let progress = ProgressTracker::new();
        let task = tokio::spawn({
            let engine = engine.clone();
            let request = request.clone();
            let control = control.clone();
            let progress = progress.clone();
            async move { engine.download(&request, &control, &progress).await }
        });

        timeout(TEST_WAIT, started.notified())
            .await
            .expect("server did not start the transfer");
        control.cancel();
        let error = timeout(TEST_WAIT, task)
            .await
            .expect("cancelled download did not return")
            .expect("download task panicked")
            .expect_err("cancelled download must fail");
        release.notify_waiters();

        assert_eq!(error.kind(), DownloadErrorKind::Cancelled);
        assert_eq!(error.reason_code(), "operation_cancelled");
        assert_eq!(progress.snapshot().active_connections, 0);
        assert_eq!(progress.snapshot().stage, ProgressStage::Failed);
        assert!(request.part_path.exists());
        assert!(request.journal_path().exists());
        assert!(!request.destination_path.exists());
    }

    #[tokio::test]
    async fn commit_refuses_overwrite_and_preserves_partial_state() {
        let dir = TestDir::new();
        let data = vec![17_u8; 32 * 1024];
        let payload = data.clone();
        let server =
            TestServer::spawn(move |request| range_reply(&request, &payload, "\"v1\"")).await;
        let engine = engine_for(&[&server], &fast_config());
        let request = request_for(&[&server], "/overwrite", &dir, None);
        fs::write(&request.destination_path, b"keep-existing").unwrap();

        let error = run_download(
            &engine,
            &request,
            &ControlToken::new(),
            &ProgressTracker::new(),
        )
        .await
        .expect_err("existing destination must be refused");

        assert_eq!(error.kind(), DownloadErrorKind::Conflict);
        assert_eq!(error.reason_code(), "destination_exists");
        assert_eq!(
            fs::read(&request.destination_path).unwrap(),
            b"keep-existing"
        );
        assert!(request.part_path.exists());
        assert_eq!(fs::read(&request.part_path).unwrap(), data);
        assert!(request.journal_path().exists());
    }

    #[tokio::test]
    async fn final_digest_mismatch_never_commits_and_invalidates_checkpoints() {
        let dir = TestDir::new();
        let data = vec![19_u8; 32 * 1024];
        let payload = data.clone();
        let server =
            TestServer::spawn(move |request| range_reply(&request, &payload, "\"v1\"")).await;
        let engine = engine_for(&[&server], &fast_config());
        let mut wrong = hash_file_bytes(&data).into_bytes();
        wrong[0] ^= 0x80;
        let request = request_for(
            &[&server],
            "/digest",
            &dir,
            Some(Blake3Digest::from_bytes(wrong)),
        );

        let error = run_download(
            &engine,
            &request,
            &ControlToken::new(),
            &ProgressTracker::new(),
        )
        .await
        .expect_err("digest mismatch must fail");

        assert_eq!(error.kind(), DownloadErrorKind::Integrity);
        assert_eq!(error.reason_code(), "digest_mismatch");
        assert!(!request.destination_path.exists());
        assert!(request.part_path.exists());
        let read = JournalReader::new(JournalLimits::default())
            .expect("default reader")
            .read_path(request.journal_path())
            .expect("invalidated journal must remain readable");
        assert_eq!(read.len(), 1, "only the header may remain after mismatch");
    }

    #[tokio::test]
    async fn paused_download_starts_no_request_until_resumed() {
        let dir = TestDir::new();
        let data = vec![23_u8; 32 * 1024];
        let payload = data.clone();
        let server =
            TestServer::spawn(move |request| range_reply(&request, &payload, "\"v1\"")).await;
        let engine = engine_for(&[&server], &fast_config());
        let request = request_for(&[&server], "/paused", &dir, None);
        let control = ControlToken::new();
        control.pause();
        let progress = ProgressTracker::new();
        let task = tokio::spawn({
            let engine = engine.clone();
            let request = request.clone();
            let control = control.clone();
            let progress = progress.clone();
            async move { engine.download(&request, &control, &progress).await }
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(server.requests().is_empty());
        assert!(!task.is_finished());

        control.resume();
        let report = timeout(TEST_WAIT, task)
            .await
            .expect("resumed download timed out")
            .expect("download task panicked")
            .expect("resumed download must succeed");
        assert_eq!(report.mode, FileDownloadMode::Range);
        assert_eq!(fs::read(&request.destination_path).unwrap(), data);
    }

    fn hash_file_bytes(data: &[u8]) -> Blake3Digest {
        crate::verify::hash_bytes(data)
    }

    fn correct_checkpoint(plan: &SegmentPlan, data: &[u8], index: usize) -> SegmentCheckpoint {
        let segment = plan.segments()[index];
        let digest =
            crate::verify::hash_bytes(&data[segment.offset() as usize..segment.end() as usize]);
        SegmentCheckpoint {
            segment_index: index as u64,
            offset: segment.offset(),
            length: segment.length(),
            digest,
        }
    }

    fn seed_resume_state(
        part_path: &Path,
        journal_path: &Path,
        part_bytes: &[u8],
        plan: &SegmentPlan,
        etag_opaque: &[u8],
        expected: Option<Blake3Digest>,
        checkpoints: &[SegmentCheckpoint],
    ) {
        fs::write(part_path, part_bytes).expect("seed partial file");
        let validator = ResourceValidator::StrongEtag(ETag::strong(etag_opaque).unwrap());
        let header = ResumeHeader {
            total_len: plan.total_len(),
            source_identity: Some(validator_identity(&validator)),
            expected_file_digest: expected,
            segment_plan_digest: segment_plan_digest(plan),
        };
        let mut appender =
            JournalAppender::open(journal_path, JournalLimits::default()).expect("open journal");
        appender
            .append_durable(&ResumeRecord::Header(header).encode().unwrap())
            .expect("append resume header");
        for checkpoint in checkpoints {
            appender
                .append_durable(&ResumeRecord::Segment(*checkpoint).encode().unwrap())
                .expect("append checkpoint");
        }
    }

    fn dummy_reply() -> impl Fn(RecordedRequest) -> TestReply {
        |_| TestReply::close()
    }

    struct FixedSpaceProbe(u64);

    impl SpaceProbe for FixedSpaceProbe {
        fn available_space(&self, _path: &Path) -> Result<u64, DownloadError> {
            Ok(self.0)
        }
    }
}
