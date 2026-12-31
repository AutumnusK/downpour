//! Bounded, transport-independent object-batch scheduling.
//!
//! [`ObjectFetcher`] supplies indexed objects, [`ObjectConsumer`] accepts their
//! bytes, and [`run_object_batch`] coordinates concurrency, fail-fast
//! cancellation, pause/resume, and progress updates. HTTP support builds on
//! this module but is not required to use it.

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;

use bytes::Bytes;
use tokio::sync::watch;
use tokio::task::{JoinError, JoinSet};

use crate::cancel::{ControlState, ControlToken, OPERATION_CANCELLED};
use crate::error::{DownloadError, DownloadErrorKind};
use crate::progress::{ProgressStage, ProgressTracker};

/// Default maximum number of objects in flight for an object batch.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 16;

/// Largest accepted value for [`ObjectBatchOptions::max_in_flight`].
pub const MAX_IN_FLIGHT: usize = 1024;

/// Validated scheduling options for an object batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectBatchOptions {
    /// Maximum number of objects in flight at once.
    ///
    /// A task occupies one slot from spawning until both its fetch and its
    /// consumer future finish. The value must be in `1..=MAX_IN_FLIGHT`.
    pub max_in_flight: usize,
}

impl Default for ObjectBatchOptions {
    fn default() -> Self {
        Self {
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        }
    }
}

impl ObjectBatchOptions {
    /// Validates the configured concurrency limit.
    ///
    /// Returns a [`DownloadErrorKind::Validation`] error with a stable reason
    /// code when the limit is zero or exceeds the maximum accepted value (1024).
    pub fn validate(&self) -> Result<(), DownloadError> {
        if self.max_in_flight == 0 {
            return Err(DownloadError::new(
                DownloadErrorKind::Validation,
                "object_batch_max_in_flight_zero",
            ));
        }
        if self.max_in_flight > MAX_IN_FLIGHT {
            return Err(DownloadError::new(
                DownloadErrorKind::Validation,
                "object_batch_max_in_flight_out_of_range",
            ));
        }
        Ok(())
    }
}

/// Aggregate result of a successful object batch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BatchReport {
    /// Number of objects fetched and accepted by the consumer.
    pub completed_objects: usize,
    /// Total bytes accepted by the consumer.
    ///
    /// The total uses saturating arithmetic if the accumulated byte count
    /// exceeds `u64::MAX`.
    pub completed_bytes: u64,
}

/// Fetches one indexed object from a caller-provided transport.
///
/// This trait is the extension point for [`run_object_batch`]. An
/// implementation may obtain bytes from any source; the scheduler only sees
/// indexed futures and does not assume HTTP.
///
/// The returned future is owned by the scheduler and is cancelled by dropping
/// it when another object fails or the batch is cancelled. Implementations
/// must therefore treat their future as cancellation-safe and must return
/// sanitized [`DownloadError`] values that contain no URLs, credentials, or
/// upstream error text.
pub trait ObjectFetcher: Send + Sync {
    /// Fetches the object identified by `index`.
    ///
    /// The scheduler calls this method at most once for each index in
    /// `0..object_count`, except that an invocation may be dropped before it
    /// completes when the batch is cancelled or fails fast.
    fn fetch(
        &self,
        index: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, DownloadError>> + Send + '_>>;
}

/// Consumes one successfully fetched object.
///
/// A consumer is invoked only after the matching fetch has succeeded. It may
/// reject the object by returning a sanitized [`DownloadError`]. Its future is
/// cancelled by dropping it if the batch is cancelled or another task fails.
pub trait ObjectConsumer: Send + Sync {
    /// Consumes the bytes fetched for `index`.
    ///
    /// The scheduler calls this method at most once for each object. Consumer
    /// futures may overlap for different objects up to the configured
    /// in-flight limit. Callback ordering is completion-driven rather than
    /// input-index order, and no total ordering between objects is guaranteed.
    fn consume(
        &self,
        index: usize,
        bytes: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<(), DownloadError>> + Send + '_>>;
}

type ObjectTaskResult = Result<u64, DownloadError>;

enum SchedulerEvent {
    ControlChanged(bool),
    TaskJoined(Option<Result<ObjectTaskResult, JoinError>>),
}

/// Runs a bounded object batch for indices `0..object_count`.
///
/// At most [`ObjectBatchOptions::max_in_flight`] object tasks are alive at
/// once. Each task fetches one object, invokes the consumer after a successful
/// fetch, and advances completed progress only after the consumer succeeds.
/// Consumer futures may run concurrently in fetch-completion order rather
/// than input-index order; no total ordering between objects is guaranteed.
///
/// On success, every index is fetched and consumed exactly once, all tasks are
/// joined, the progress stage becomes [`ProgressStage::Completed`], and the
/// returned [`BatchReport`] contains the accepted object count and bytes.
///
/// The repository includes a complete
/// [custom object batch example](https://github.com/AutumnusK/downpour/blob/main/examples/generic_object_batch.rs).
///
/// # Errors
///
/// Returns a validation error when `options` is invalid, the first fetch or
/// consumer error, a sanitized internal error if a spawned task cannot be
/// joined, or a cancellation error after the token is cancelled. Cancellation
/// uses [`DownloadErrorKind::Cancelled`] and [`OPERATION_CANCELLED`].
///
/// # Pause and cancellation
///
/// While the [`ControlToken`] is paused, the scheduler does not spawn new
/// object tasks. Tasks already in flight are allowed to finish, and resuming
/// wakes blocked scheduling. Cancelling the token stops new scheduling,
/// cancels in-flight fetch and consumer futures, and joins every spawned task
/// before returning a [`DownloadErrorKind::Cancelled`] error with reason code
/// [`OPERATION_CANCELLED`].
///
/// Fail-fast handling is deterministic in what it returns: the first fetch or
/// consumer error observed by the scheduler is retained unchanged, no new
/// objects are started, and all other spawned tasks are cancelled and joined
/// before that error is returned. Cleanup join errors and later task errors
/// do not replace the retained error. Objects whose tasks were never started
/// remain untouched.
///
/// # Progress
///
/// For valid options, the stage is set to [`ProgressStage::Downloading`] when
/// execution begins, then to [`ProgressStage::Completed`] or
/// [`ProgressStage::Failed`] on return. `active_connections` is incremented
/// exactly around each fetch and decremented when the fetch completes or is
/// dropped. `completed_bytes` advances only after a consumer accepts an
/// object. The scheduler does not reset counters already present in a shared
/// tracker; after all tasks are joined, this batch contributes zero active
/// connections.
pub async fn run_object_batch<F, C>(
    fetcher: F,
    consumer: C,
    object_count: usize,
    options: ObjectBatchOptions,
    control: ControlToken,
    progress: ProgressTracker,
) -> Result<BatchReport, DownloadError>
where
    F: ObjectFetcher + 'static,
    C: ObjectConsumer + 'static,
{
    options.validate()?;

    progress.set_stage(ProgressStage::Downloading);
    if control.is_cancelled() {
        progress.set_stage(ProgressStage::Failed);
        return Err(operation_cancelled());
    }

    if object_count == 0 {
        progress.set_stage(ProgressStage::Completed);
        return Ok(BatchReport::default());
    }

    let fetcher = Arc::new(fetcher);
    let consumer = Arc::new(consumer);
    let mut tasks: JoinSet<ObjectTaskResult> = JoinSet::new();
    let mut next_index = 0usize;
    let mut completed_objects = 0usize;
    let mut completed_bytes = 0u64;

    let mut control_rx = control.subscribe();
    control_rx.borrow_and_update();

    loop {
        if control.is_cancelled() {
            abort_and_join(&mut tasks).await;
            progress.set_stage(ProgressStage::Failed);
            return Err(operation_cancelled());
        }

        while next_index < object_count
            && tasks.len() < options.max_in_flight
            && control.is_running()
        {
            let index = next_index;
            next_index += 1;
            let task_fetcher = Arc::clone(&fetcher);
            let task_consumer = Arc::clone(&consumer);
            let task_control = control.clone();
            let task_progress = progress.clone();

            tasks.spawn(async move {
                run_object_task(
                    task_fetcher,
                    task_consumer,
                    index,
                    task_control,
                    task_progress,
                )
                .await
            });
        }

        if next_index == object_count && tasks.is_empty() {
            progress.set_stage(ProgressStage::Completed);
            return Ok(BatchReport {
                completed_objects,
                completed_bytes,
            });
        }

        match next_scheduler_event(&mut tasks, &mut control_rx).await {
            SchedulerEvent::ControlChanged(true) => {}
            SchedulerEvent::ControlChanged(false) => {
                abort_and_join(&mut tasks).await;
                progress.set_stage(ProgressStage::Failed);
                return Err(DownloadError::new(
                    DownloadErrorKind::Internal,
                    "object_control_channel_closed",
                ));
            }
            SchedulerEvent::TaskJoined(Some(Ok(Ok(bytes)))) => {
                completed_objects = completed_objects.saturating_add(1);
                completed_bytes = completed_bytes.saturating_add(bytes);
            }
            SchedulerEvent::TaskJoined(Some(Ok(Err(error)))) => {
                abort_and_join(&mut tasks).await;
                progress.set_stage(ProgressStage::Failed);
                return Err(error);
            }
            SchedulerEvent::TaskJoined(Some(Err(join_error))) => {
                abort_and_join(&mut tasks).await;
                progress.set_stage(ProgressStage::Failed);
                let reason_code = if join_error.is_panic() {
                    "object_task_panicked"
                } else {
                    "object_task_join_failed"
                };
                return Err(DownloadError::new(DownloadErrorKind::Internal, reason_code));
            }
            SchedulerEvent::TaskJoined(None) => {}
        }
    }
}

async fn run_object_task<F, C>(
    fetcher: Arc<F>,
    consumer: Arc<C>,
    index: usize,
    control: ControlToken,
    progress: ProgressTracker,
) -> ObjectTaskResult
where
    F: ObjectFetcher + ?Sized,
    C: ObjectConsumer + ?Sized,
{
    let bytes = {
        let _active_fetch = ActiveFetchGuard::new(&progress);
        let fetch_result = cancellable(fetcher.fetch(index), &control).await?;
        fetch_result?
    };

    let byte_count = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let consume_result = cancellable(consumer.consume(index, bytes), &control).await?;
    consume_result?;

    progress.advance_completed_bytes(byte_count);
    Ok(byte_count)
}

struct ActiveFetchGuard<'a> {
    progress: &'a ProgressTracker,
    incremented: bool,
}

impl<'a> ActiveFetchGuard<'a> {
    fn new(progress: &'a ProgressTracker) -> Self {
        let incremented = progress.increment_active_connections();
        Self {
            progress,
            incremented,
        }
    }
}

impl Drop for ActiveFetchGuard<'_> {
    fn drop(&mut self) {
        if self.incremented {
            self.progress.decrement_active_connections();
        }
    }
}

async fn cancellable<T, F>(future: F, control: &ControlToken) -> Result<T, DownloadError>
where
    F: Future<Output = T>,
{
    let mut future = pin!(future);
    let mut cancelled = pin!(control.wait_until_cancelled());

    std::future::poll_fn(|cx| {
        if cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(operation_cancelled()));
        }

        future.as_mut().poll(cx).map(Ok)
    })
    .await
}

async fn next_scheduler_event(
    tasks: &mut JoinSet<ObjectTaskResult>,
    control_rx: &mut watch::Receiver<ControlState>,
) -> SchedulerEvent {
    if tasks.is_empty() {
        return match control_rx.changed().await {
            Ok(()) => SchedulerEvent::ControlChanged(true),
            Err(_) => SchedulerEvent::ControlChanged(false),
        };
    }

    let mut joined = pin!(tasks.join_next());
    let mut changed = pin!(control_rx.changed());

    std::future::poll_fn(|cx| {
        if let Poll::Ready(result) = changed.as_mut().poll(cx) {
            return Poll::Ready(SchedulerEvent::ControlChanged(result.is_ok()));
        }

        if let Poll::Ready(result) = joined.as_mut().poll(cx) {
            return Poll::Ready(SchedulerEvent::TaskJoined(result));
        }

        Poll::Pending
    })
    .await
}

async fn abort_and_join(tasks: &mut JoinSet<ObjectTaskResult>) {
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

fn operation_cancelled() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Cancelled, OPERATION_CANCELLED)
}

#[cfg(test)]
mod tests {
    use std::future::{Future, pending};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::sync::{Barrier, Semaphore};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    use super::*;

    const WAIT: Duration = Duration::from_secs(5);

    struct DropCounter(Arc<AtomicUsize>);

    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct CountingFetcher {
        calls: Arc<AtomicUsize>,
    }

    impl ObjectFetcher for CountingFetcher {
        fn fetch(
            &self,
            _index: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Bytes, DownloadError>> + Send + '_>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(Bytes::from_static(b"x")) })
        }
    }

    struct CountingConsumer {
        calls: Arc<AtomicUsize>,
    }

    impl ObjectConsumer for CountingConsumer {
        fn consume(
            &self,
            _index: usize,
            _bytes: Bytes,
        ) -> Pin<Box<dyn Future<Output = Result<(), DownloadError>> + Send + '_>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
    }

    fn options(max_in_flight: usize) -> ObjectBatchOptions {
        ObjectBatchOptions { max_in_flight }
    }

    fn assert_cancelled(error: DownloadError) {
        assert_eq!(error.kind(), DownloadErrorKind::Cancelled);
        assert_eq!(error.reason_code(), OPERATION_CANCELLED);
        assert_eq!(error.to_string(), "cancelled: operation_cancelled");
    }

    async fn finish(
        handle: JoinHandle<Result<BatchReport, DownloadError>>,
    ) -> Result<BatchReport, DownloadError> {
        timeout(WAIT, handle)
            .await
            .expect("batch should finish")
            .expect("batch task should not panic")
    }

    #[tokio::test]
    async fn zero_objects_completes_without_fetch_or_consume() {
        let fetch_calls = Arc::new(AtomicUsize::new(0));
        let consume_calls = Arc::new(AtomicUsize::new(0));
        let progress = ProgressTracker::new();

        let result = timeout(
            WAIT,
            run_object_batch(
                CountingFetcher {
                    calls: Arc::clone(&fetch_calls),
                },
                CountingConsumer {
                    calls: Arc::clone(&consume_calls),
                },
                0,
                options(4),
                ControlToken::new(),
                progress.clone(),
            ),
        )
        .await
        .expect("empty batch should finish");

        assert_eq!(result, Ok(BatchReport::default()));
        assert_eq!(fetch_calls.load(Ordering::SeqCst), 0);
        assert_eq!(consume_calls.load(Ordering::SeqCst), 0);
        assert_eq!(progress.snapshot().stage, ProgressStage::Completed);
        assert_eq!(progress.snapshot().active_connections, 0);
        assert_eq!(progress.snapshot().completed_bytes, 0);
    }

    #[tokio::test]
    async fn invalid_limits_are_rejected_before_work_starts() {
        let cases = [
            (0, "object_batch_max_in_flight_zero"),
            (MAX_IN_FLIGHT + 1, "object_batch_max_in_flight_out_of_range"),
        ];

        for (limit, expected_code) in cases {
            let fetch_calls = Arc::new(AtomicUsize::new(0));
            let consume_calls = Arc::new(AtomicUsize::new(0));
            let progress = ProgressTracker::new();

            let result = timeout(
                WAIT,
                run_object_batch(
                    CountingFetcher {
                        calls: Arc::clone(&fetch_calls),
                    },
                    CountingConsumer {
                        calls: Arc::clone(&consume_calls),
                    },
                    3,
                    options(limit),
                    ControlToken::new(),
                    progress.clone(),
                ),
            )
            .await
            .expect("invalid batch should return immediately");

            let error = result.expect_err("invalid limit should fail validation");
            assert_eq!(error.kind(), DownloadErrorKind::Validation);
            assert_eq!(error.reason_code(), expected_code);
            assert_eq!(fetch_calls.load(Ordering::SeqCst), 0);
            assert_eq!(consume_calls.load(Ordering::SeqCst), 0);
            assert_eq!(progress.snapshot().stage, ProgressStage::Queued);
            assert_eq!(progress.snapshot().active_connections, 0);
            assert_eq!(progress.snapshot().completed_bytes, 0);
        }
    }

    struct BoundedFetcher {
        active: Arc<AtomicUsize>,
        max_active: Arc<AtomicUsize>,
        max_progress_active: Arc<AtomicU64>,
        fetch_calls: Arc<AtomicUsize>,
        barrier: Arc<Barrier>,
        progress: ProgressTracker,
    }

    impl ObjectFetcher for BoundedFetcher {
        fn fetch(
            &self,
            index: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Bytes, DownloadError>> + Send + '_>> {
            let active = Arc::clone(&self.active);
            let max_active = Arc::clone(&self.max_active);
            let max_progress_active = Arc::clone(&self.max_progress_active);
            let fetch_calls = Arc::clone(&self.fetch_calls);
            let barrier = Arc::clone(&self.barrier);
            let progress = self.progress.clone();

            Box::pin(async move {
                fetch_calls.fetch_add(1, Ordering::SeqCst);
                let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_active.fetch_max(current, Ordering::SeqCst);
                max_progress_active
                    .fetch_max(progress.snapshot().active_connections, Ordering::SeqCst);

                let _ = barrier.wait().await;

                active.fetch_sub(1, Ordering::SeqCst);
                let length = (index % 17) + 1;
                Ok(Bytes::from(vec![0xa5; length]))
            })
        }
    }

    struct RecordingConsumer {
        seen: Arc<Mutex<Vec<usize>>>,
        consume_calls: Arc<AtomicUsize>,
    }

    impl ObjectConsumer for RecordingConsumer {
        fn consume(
            &self,
            index: usize,
            bytes: Bytes,
        ) -> Pin<Box<dyn Future<Output = Result<(), DownloadError>> + Send + '_>> {
            let seen = Arc::clone(&self.seen);
            let consume_calls = Arc::clone(&self.consume_calls);

            Box::pin(async move {
                let expected_length = (index % 17) + 1;
                if bytes.len() != expected_length {
                    return Err(DownloadError::new(
                        DownloadErrorKind::Integrity,
                        "unexpected_object_length",
                    ));
                }

                seen.lock()
                    .expect("consumer record lock poisoned")
                    .push(index);
                consume_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn concurrency_is_bounded_and_every_object_is_consumed_once() {
        const OBJECT_COUNT: usize = 64;
        const CONCURRENCY: usize = 4;

        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let max_progress_active = Arc::new(AtomicU64::new(0));
        let fetch_calls = Arc::new(AtomicUsize::new(0));
        let consume_calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::with_capacity(OBJECT_COUNT)));
        let progress = ProgressTracker::new();

        let report = timeout(
            WAIT,
            run_object_batch(
                BoundedFetcher {
                    active: Arc::clone(&active),
                    max_active: Arc::clone(&max_active),
                    max_progress_active: Arc::clone(&max_progress_active),
                    fetch_calls: Arc::clone(&fetch_calls),
                    barrier: Arc::new(Barrier::new(CONCURRENCY)),
                    progress: progress.clone(),
                },
                RecordingConsumer {
                    seen: Arc::clone(&seen),
                    consume_calls: Arc::clone(&consume_calls),
                },
                OBJECT_COUNT,
                options(CONCURRENCY),
                ControlToken::new(),
                progress.clone(),
            ),
        )
        .await
        .expect("bounded batch should finish")
        .expect("bounded batch should succeed");

        let expected_bytes: u64 = (0..OBJECT_COUNT)
            .map(|index| ((index % 17) + 1) as u64)
            .sum();

        assert_eq!(report.completed_objects, OBJECT_COUNT);
        assert_eq!(report.completed_bytes, expected_bytes);
        assert_eq!(fetch_calls.load(Ordering::SeqCst), OBJECT_COUNT);
        assert_eq!(consume_calls.load(Ordering::SeqCst), OBJECT_COUNT);
        assert!(max_active.load(Ordering::SeqCst) <= CONCURRENCY);
        assert_eq!(max_active.load(Ordering::SeqCst), CONCURRENCY);
        assert!(max_progress_active.load(Ordering::SeqCst) <= CONCURRENCY as u64);
        assert_eq!(active.load(Ordering::SeqCst), 0);

        let mut indices = seen.lock().expect("consumer record lock poisoned").clone();
        indices.sort_unstable();
        assert_eq!(indices, (0..OBJECT_COUNT).collect::<Vec<_>>());

        let snapshot = progress.snapshot();
        assert_eq!(snapshot.stage, ProgressStage::Completed);
        assert_eq!(snapshot.active_connections, 0);
        assert_eq!(snapshot.completed_bytes, expected_bytes);
    }

    #[tokio::test]
    async fn pause_blocks_new_fetches_until_resume() {
        let fetch_calls = Arc::new(AtomicUsize::new(0));
        let consume_calls = Arc::new(AtomicUsize::new(0));
        let progress = ProgressTracker::new();
        let token = ControlToken::new();
        assert!(token.pause());

        let mut progress_rx = progress.subscribe();
        let handle = tokio::spawn(run_object_batch(
            CountingFetcher {
                calls: Arc::clone(&fetch_calls),
            },
            CountingConsumer {
                calls: Arc::clone(&consume_calls),
            },
            5,
            options(2),
            token.clone(),
            progress.clone(),
        ));

        timeout(WAIT, async {
            loop {
                if progress_rx.borrow_and_update().stage == ProgressStage::Downloading {
                    break;
                }
                progress_rx
                    .changed()
                    .await
                    .expect("progress channel should remain open");
            }
        })
        .await
        .expect("batch should enter the downloading stage");

        assert!(!handle.is_finished());
        assert_eq!(fetch_calls.load(Ordering::SeqCst), 0);
        assert_eq!(consume_calls.load(Ordering::SeqCst), 0);
        assert_eq!(progress.snapshot().active_connections, 0);
        assert_eq!(progress.snapshot().completed_bytes, 0);

        assert!(token.resume());
        let report = finish(handle).await.expect("resumed batch should succeed");

        assert_eq!(report.completed_objects, 5);
        assert_eq!(report.completed_bytes, 5);
        assert_eq!(fetch_calls.load(Ordering::SeqCst), 5);
        assert_eq!(consume_calls.load(Ordering::SeqCst), 5);
        assert_eq!(progress.snapshot().stage, ProgressStage::Completed);
        assert_eq!(progress.snapshot().active_connections, 0);
        assert_eq!(progress.snapshot().completed_bytes, 5);
    }

    struct BlockingFetcher {
        started: Arc<Semaphore>,
        fetch_calls: Arc<AtomicUsize>,
        dropped: Arc<AtomicUsize>,
    }

    impl ObjectFetcher for BlockingFetcher {
        fn fetch(
            &self,
            _index: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Bytes, DownloadError>> + Send + '_>> {
            let started = Arc::clone(&self.started);
            let fetch_calls = Arc::clone(&self.fetch_calls);
            let dropped = Arc::clone(&self.dropped);

            fetch_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let _drop_counter = DropCounter(dropped);
                started.add_permits(1);
                pending::<()>().await;
                unreachable!("blocked fetch should be cancelled")
            })
        }
    }

    #[tokio::test]
    async fn cancellation_while_fetch_is_blocked_joins_all_tasks_and_clears_active() {
        let started = Arc::new(Semaphore::new(0));
        let fetch_calls = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let consume_calls = Arc::new(AtomicUsize::new(0));
        let progress = ProgressTracker::new();
        let token = ControlToken::new();

        let handle = tokio::spawn(run_object_batch(
            BlockingFetcher {
                started: Arc::clone(&started),
                fetch_calls: Arc::clone(&fetch_calls),
                dropped: Arc::clone(&dropped),
            },
            CountingConsumer {
                calls: Arc::clone(&consume_calls),
            },
            8,
            options(2),
            token.clone(),
            progress.clone(),
        ));

        let permits = timeout(WAIT, started.acquire_many(2))
            .await
            .expect("two fetches should start")
            .expect("start semaphore should remain open");
        assert_eq!(progress.snapshot().active_connections, 2);

        assert!(token.cancel());
        drop(permits);

        let error = finish(handle)
            .await
            .expect_err("cancelled batch should fail");
        assert_cancelled(error);

        assert_eq!(fetch_calls.load(Ordering::SeqCst), 2);
        assert_eq!(consume_calls.load(Ordering::SeqCst), 0);
        assert_eq!(dropped.load(Ordering::SeqCst), 2);
        assert_eq!(progress.snapshot().active_connections, 0);
        assert_eq!(progress.snapshot().completed_bytes, 0);
        assert_eq!(progress.snapshot().stage, ProgressStage::Failed);
    }

    #[tokio::test]
    async fn cancellation_before_start_returns_stable_cancelled_error() {
        let fetch_calls = Arc::new(AtomicUsize::new(0));
        let consume_calls = Arc::new(AtomicUsize::new(0));
        let progress = ProgressTracker::new();
        let token = ControlToken::new();
        assert!(token.cancel());

        let error = timeout(
            WAIT,
            run_object_batch(
                CountingFetcher {
                    calls: Arc::clone(&fetch_calls),
                },
                CountingConsumer {
                    calls: Arc::clone(&consume_calls),
                },
                4,
                options(2),
                token,
                progress.clone(),
            ),
        )
        .await
        .expect("cancelled batch should return immediately")
        .expect_err("cancelled batch should fail");

        assert_cancelled(error);
        assert_eq!(fetch_calls.load(Ordering::SeqCst), 0);
        assert_eq!(consume_calls.load(Ordering::SeqCst), 0);
        assert_eq!(progress.snapshot().active_connections, 0);
        assert_eq!(progress.snapshot().stage, ProgressStage::Failed);
    }

    struct FailFastFetcher {
        barrier: Arc<Barrier>,
        fetch_calls: Arc<AtomicUsize>,
        dropped: Arc<AtomicUsize>,
        failure: DownloadError,
    }

    impl ObjectFetcher for FailFastFetcher {
        fn fetch(
            &self,
            index: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Bytes, DownloadError>> + Send + '_>> {
            let barrier = Arc::clone(&self.barrier);
            let fetch_calls = Arc::clone(&self.fetch_calls);
            let dropped = Arc::clone(&self.dropped);
            let failure = self.failure;

            Box::pin(async move {
                fetch_calls.fetch_add(1, Ordering::SeqCst);
                match index {
                    0 => {
                        let _ = barrier.wait().await;
                        Err(failure)
                    }
                    1 => {
                        let _drop_counter = DropCounter(dropped);
                        let _ = barrier.wait().await;
                        pending::<()>().await;
                        unreachable!("blocked sibling fetch should be cancelled")
                    }
                    _ => Err(DownloadError::new(
                        DownloadErrorKind::Internal,
                        "unexpected_object_fetch",
                    )),
                }
            })
        }
    }

    #[tokio::test]
    async fn fetch_error_is_fail_fast_and_joins_sibling_work() {
        let barrier = Arc::new(Barrier::new(2));
        let fetch_calls = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let consume_calls = Arc::new(AtomicUsize::new(0));
        let progress = ProgressTracker::new();
        let failure = DownloadError::new(DownloadErrorKind::Network, "mock_fetch_failed");

        let error = timeout(
            WAIT,
            run_object_batch(
                FailFastFetcher {
                    barrier,
                    fetch_calls: Arc::clone(&fetch_calls),
                    dropped: Arc::clone(&dropped),
                    failure,
                },
                CountingConsumer {
                    calls: Arc::clone(&consume_calls),
                },
                8,
                options(2),
                ControlToken::new(),
                progress.clone(),
            ),
        )
        .await
        .expect("failing batch should finish")
        .expect_err("failing batch should return the fetch error");

        assert_eq!(error, failure);
        assert_eq!(fetch_calls.load(Ordering::SeqCst), 2);
        assert_eq!(consume_calls.load(Ordering::SeqCst), 0);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert_eq!(progress.snapshot().active_connections, 0);
        assert_eq!(progress.snapshot().completed_bytes, 0);
        assert_eq!(progress.snapshot().stage, ProgressStage::Failed);
    }

    struct ImmediateFetcher {
        fetch_calls: Arc<AtomicUsize>,
    }

    impl ObjectFetcher for ImmediateFetcher {
        fn fetch(
            &self,
            _index: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Bytes, DownloadError>> + Send + '_>> {
            self.fetch_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(Bytes::from_static(b"body")) })
        }
    }

    struct FailingConsumer {
        barrier: Arc<Barrier>,
        consume_calls: Arc<AtomicUsize>,
        dropped: Arc<AtomicUsize>,
        failure: DownloadError,
    }

    impl ObjectConsumer for FailingConsumer {
        fn consume(
            &self,
            index: usize,
            _bytes: Bytes,
        ) -> Pin<Box<dyn Future<Output = Result<(), DownloadError>> + Send + '_>> {
            let barrier = Arc::clone(&self.barrier);
            let consume_calls = Arc::clone(&self.consume_calls);
            let dropped = Arc::clone(&self.dropped);
            let failure = self.failure;

            Box::pin(async move {
                consume_calls.fetch_add(1, Ordering::SeqCst);
                match index {
                    0 => {
                        let _ = barrier.wait().await;
                        Err(failure)
                    }
                    1 => {
                        let _drop_counter = DropCounter(dropped);
                        let _ = barrier.wait().await;
                        pending::<()>().await;
                        unreachable!("blocked sibling consumer should be cancelled")
                    }
                    _ => Err(DownloadError::new(
                        DownloadErrorKind::Internal,
                        "unexpected_object_consumer",
                    )),
                }
            })
        }
    }

    #[tokio::test]
    async fn consumer_error_is_returned_and_blocks_further_work() {
        let barrier = Arc::new(Barrier::new(2));
        let fetch_calls = Arc::new(AtomicUsize::new(0));
        let consume_calls = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let progress = ProgressTracker::new();
        let failure = DownloadError::new(DownloadErrorKind::Integrity, "mock_consumer_rejected");

        let error = timeout(
            WAIT,
            run_object_batch(
                ImmediateFetcher {
                    fetch_calls: Arc::clone(&fetch_calls),
                },
                FailingConsumer {
                    barrier,
                    consume_calls: Arc::clone(&consume_calls),
                    dropped: Arc::clone(&dropped),
                    failure,
                },
                8,
                options(2),
                ControlToken::new(),
                progress.clone(),
            ),
        )
        .await
        .expect("failing consumer batch should finish")
        .expect_err("failing consumer batch should return the consumer error");

        assert_eq!(error, failure);
        assert_eq!(fetch_calls.load(Ordering::SeqCst), 2);
        assert_eq!(consume_calls.load(Ordering::SeqCst), 2);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert_eq!(progress.snapshot().active_connections, 0);
        assert_eq!(progress.snapshot().completed_bytes, 0);
        assert_eq!(progress.snapshot().stage, ProgressStage::Failed);
    }
}
