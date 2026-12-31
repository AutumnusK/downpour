use std::future::{Future, pending};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use downpour::{
    Bytes, ControlToken, DownloadError, DownloadErrorKind, ObjectBatchOptions, ObjectConsumer,
    ObjectFetcher, ProgressStage, ProgressTracker, run_object_batch,
};
use tokio::sync::{Barrier, Semaphore};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

fn object_len(index: usize) -> usize {
    (index % 5) + 1
}

#[derive(Default)]
struct Probe {
    tasks_in_flight: AtomicUsize,
    max_tasks_in_flight: AtomicUsize,
    fetch_indices: Mutex<Vec<usize>>,
    consume_indices: Mutex<Vec<usize>>,
    accepted_bytes: AtomicUsize,
}

struct BarrierFetcher {
    probe: Arc<Probe>,
    barrier: Arc<Barrier>,
}

impl ObjectFetcher for BarrierFetcher {
    fn fetch(
        &self,
        index: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, DownloadError>> + Send + '_>> {
        let probe = Arc::clone(&self.probe);
        let barrier = Arc::clone(&self.barrier);

        Box::pin(async move {
            probe
                .fetch_indices
                .lock()
                .expect("fetch index lock poisoned")
                .push(index);
            let active = probe.tasks_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            probe
                .max_tasks_in_flight
                .fetch_max(active, Ordering::SeqCst);

            let _ = barrier.wait().await;

            let byte = u8::try_from(index).expect("fixture index should fit in u8");
            Ok(Bytes::from(vec![byte; object_len(index)]))
        })
    }
}

struct CheckingConsumer {
    probe: Arc<Probe>,
}

impl ObjectConsumer for CheckingConsumer {
    fn consume(
        &self,
        index: usize,
        bytes: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<(), DownloadError>> + Send + '_>> {
        let probe = Arc::clone(&self.probe);

        Box::pin(async move {
            let byte = u8::try_from(index).expect("fixture index should fit in u8");
            let expected = vec![byte; object_len(index)];
            if bytes.as_ref() != expected.as_slice() {
                return Err(DownloadError::new(
                    DownloadErrorKind::Integrity,
                    "fixture_payload_mismatch",
                ));
            }

            probe
                .consume_indices
                .lock()
                .expect("consume index lock poisoned")
                .push(index);
            probe
                .accepted_bytes
                .fetch_add(bytes.len(), Ordering::SeqCst);
            probe.tasks_in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

#[tokio::test(flavor = "current_thread")]
async fn public_object_batch_schedules_indices_and_reports_accepted_bytes() {
    const OBJECT_COUNT: usize = 12;
    const CONCURRENCY: usize = 4;

    let probe = Arc::new(Probe::default());
    let progress = ProgressTracker::new();
    let report = timeout(
        WAIT,
        run_object_batch(
            BarrierFetcher {
                probe: Arc::clone(&probe),
                barrier: Arc::new(Barrier::new(CONCURRENCY)),
            },
            CheckingConsumer {
                probe: Arc::clone(&probe),
            },
            OBJECT_COUNT,
            ObjectBatchOptions {
                max_in_flight: CONCURRENCY,
            },
            ControlToken::new(),
            progress.clone(),
        ),
    )
    .await
    .expect("object batch timed out")
    .expect("object batch failed");

    let expected_bytes: u64 = (0..OBJECT_COUNT)
        .map(|index| object_len(index) as u64)
        .sum();
    assert_eq!(report.completed_objects, OBJECT_COUNT);
    assert_eq!(report.completed_bytes, expected_bytes);
    assert_eq!(
        probe.max_tasks_in_flight.load(Ordering::SeqCst),
        CONCURRENCY
    );
    assert_eq!(probe.tasks_in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(
        probe.accepted_bytes.load(Ordering::SeqCst) as u64,
        expected_bytes
    );

    let mut fetched = probe
        .fetch_indices
        .lock()
        .expect("fetch index lock poisoned")
        .clone();
    fetched.sort_unstable();
    assert_eq!(fetched, (0..OBJECT_COUNT).collect::<Vec<_>>());

    let mut consumed = probe
        .consume_indices
        .lock()
        .expect("consume index lock poisoned")
        .clone();
    consumed.sort_unstable();
    assert_eq!(consumed, (0..OBJECT_COUNT).collect::<Vec<_>>());

    let snapshot = progress.snapshot();
    assert_eq!(snapshot.stage, ProgressStage::Completed);
    assert_eq!(snapshot.active_connections, 0);
    assert_eq!(snapshot.completed_bytes, expected_bytes);
}

struct DropCounter(Arc<AtomicUsize>);

impl Drop for DropCounter {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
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
            pending::<Result<Bytes, DownloadError>>().await
        })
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

#[tokio::test(flavor = "current_thread")]
async fn public_object_batch_cancellation_joins_blocked_fetches() {
    let started = Arc::new(Semaphore::new(0));
    let fetch_calls = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicUsize::new(0));
    let consume_calls = Arc::new(AtomicUsize::new(0));
    let progress = ProgressTracker::new();
    let control = ControlToken::new();

    let batch = tokio::spawn(run_object_batch(
        BlockingFetcher {
            started: Arc::clone(&started),
            fetch_calls: Arc::clone(&fetch_calls),
            dropped: Arc::clone(&dropped),
        },
        CountingConsumer {
            calls: Arc::clone(&consume_calls),
        },
        8,
        ObjectBatchOptions { max_in_flight: 2 },
        control.clone(),
        progress.clone(),
    ));

    let _permits = timeout(WAIT, started.acquire_many(2))
        .await
        .expect("fetch start wait timed out")
        .expect("fetch start semaphore closed");
    assert_eq!(fetch_calls.load(Ordering::SeqCst), 2);
    assert_eq!(progress.snapshot().active_connections, 2);

    control.cancel();
    let error = timeout(WAIT, batch)
        .await
        .expect("cancelled batch timed out")
        .expect("batch task panicked")
        .expect_err("cancelled batch must fail");

    assert_eq!(error.kind(), DownloadErrorKind::Cancelled);
    assert_eq!(error.reason_code(), "operation_cancelled");
    assert_eq!(fetch_calls.load(Ordering::SeqCst), 2);
    assert_eq!(consume_calls.load(Ordering::SeqCst), 0);
    assert_eq!(dropped.load(Ordering::SeqCst), 2);
    assert_eq!(progress.snapshot().stage, ProgressStage::Failed);
    assert_eq!(progress.snapshot().active_connections, 0);
    assert_eq!(progress.snapshot().completed_bytes, 0);
}
