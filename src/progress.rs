//! Progress snapshots and reporting.
//!
//! [`ProgressTracker`] wraps a Tokio watch channel. All tracker clones and
//! subscribers share the newest [`DownloadProgress`] snapshot. Updates replace
//! the snapshot atomically, and observers that fall behind receive the latest
//! state instead of an unbounded sequence of events.
//!
//! Snapshots contain only numeric counters and a stage. They never store URLs,
//! paths, credentials, tokens, or caller-defined keys.

use std::fmt;

use tokio::sync::watch;

/// Coarse lifecycle stage for a download operation.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ProgressStage {
    /// Waiting for capacity or scheduling.
    #[default]
    Queued,
    /// Discovering source metadata, size, or range support.
    Probing,
    /// Transferring bytes from one or more sources.
    Downloading,
    /// Verifying downloaded bytes.
    Verifying,
    /// Making verified output durable and visible.
    Committing,
    /// The operation finished successfully.
    Completed,
    /// The operation ended with an error.
    Failed,
}

/// Snapshot of download progress for UI and observer use.
///
/// `completed_bytes`, `retry_count`, and `source_switches` are monotonic
/// non-decreasing counters. `active_connections` is a gauge and may rise or
/// fall. `total_bytes` is `0` while the total size is unknown or when the
/// resource is empty.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct DownloadProgress {
    /// Current lifecycle stage.
    pub stage: ProgressStage,
    /// Total size in bytes, or `0` when the size is not yet known.
    pub total_bytes: u64,
    /// Bytes completed so far.
    pub completed_bytes: u64,
    /// Current number of active transfer connections.
    pub active_connections: u64,
    /// Number of retries performed so far.
    pub retry_count: u64,
    /// Number of source switches performed so far.
    pub source_switches: u64,
}

/// Cloneable progress publisher backed by a Tokio watch channel.
///
/// Every clone shares the same snapshot. Updates are serialized and use
/// saturating arithmetic where a counter could overflow.
#[derive(Clone)]
pub struct ProgressTracker {
    progress: watch::Sender<DownloadProgress>,
}

impl ProgressTracker {
    /// Creates a tracker with the default queued snapshot.
    #[must_use]
    pub fn new() -> Self {
        Self {
            progress: watch::Sender::new(DownloadProgress::default()),
        }
    }

    /// Returns the current progress snapshot.
    #[must_use]
    pub fn snapshot(&self) -> DownloadProgress {
        *self.progress.borrow()
    }

    /// Subscribes to snapshot changes.
    ///
    /// The receiver exposes the latest snapshot immediately. The watch channel
    /// retains only the newest value, so a slow observer may skip intermediate
    /// updates. Subscribers are independent.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<DownloadProgress> {
        self.progress.subscribe()
    }

    /// Sets the lifecycle stage.
    ///
    /// Returns `true` when the snapshot changed.
    pub fn set_stage(&self, stage: ProgressStage) -> bool {
        self.modify(|progress| {
            if progress.stage == stage {
                false
            } else {
                progress.stage = stage;
                true
            }
        })
    }

    /// Sets the total byte count.
    ///
    /// A value of `0` denotes an unknown total or an empty resource. Returns
    /// `true` when the snapshot changed.
    pub fn set_total_bytes(&self, total_bytes: u64) -> bool {
        self.modify(|progress| {
            if progress.total_bytes == total_bytes {
                false
            } else {
                progress.total_bytes = total_bytes;
                true
            }
        })
    }

    /// Raises the completed byte counter to at least `completed_bytes`.
    ///
    /// This method never decreases the counter. Returns `true` when the
    /// snapshot changed.
    pub fn set_completed_bytes(&self, completed_bytes: u64) -> bool {
        self.modify(|progress| {
            if completed_bytes > progress.completed_bytes {
                progress.completed_bytes = completed_bytes;
                true
            } else {
                false
            }
        })
    }

    /// Adds `delta` to the completed byte counter using saturating arithmetic.
    ///
    /// Returns `true` when the snapshot changed.
    pub fn advance_completed_bytes(&self, delta: u64) -> bool {
        self.modify(|progress| {
            let next = progress.completed_bytes.saturating_add(delta);
            if next == progress.completed_bytes {
                false
            } else {
                progress.completed_bytes = next;
                true
            }
        })
    }

    /// Replaces the active connection gauge.
    ///
    /// The gauge may go up or down. Returns `true` when the snapshot changed.
    pub fn set_active_connections(&self, active_connections: u64) -> bool {
        self.modify(|progress| {
            if progress.active_connections == active_connections {
                false
            } else {
                progress.active_connections = active_connections;
                true
            }
        })
    }

    /// Increments active connections by one using saturating arithmetic.
    ///
    /// Returns `true` when the snapshot changed.
    pub fn increment_active_connections(&self) -> bool {
        self.modify(|progress| {
            let next = progress.active_connections.saturating_add(1);
            if next == progress.active_connections {
                false
            } else {
                progress.active_connections = next;
                true
            }
        })
    }

    /// Decrements active connections by one, saturating at zero.
    ///
    /// Returns `true` when the snapshot changed.
    pub fn decrement_active_connections(&self) -> bool {
        self.modify(|progress| {
            let next = progress.active_connections.saturating_sub(1);
            if next == progress.active_connections {
                false
            } else {
                progress.active_connections = next;
                true
            }
        })
    }

    /// Increments the retry counter by one using saturating arithmetic.
    ///
    /// Returns `true` when the snapshot changed.
    pub fn record_retry(&self) -> bool {
        self.modify(|progress| {
            let next = progress.retry_count.saturating_add(1);
            if next == progress.retry_count {
                false
            } else {
                progress.retry_count = next;
                true
            }
        })
    }

    /// Increments the source-switch counter by one using saturating arithmetic.
    ///
    /// Returns `true` when the snapshot changed.
    pub fn record_source_switch(&self) -> bool {
        self.modify(|progress| {
            let next = progress.source_switches.saturating_add(1);
            if next == progress.source_switches {
                false
            } else {
                progress.source_switches = next;
                true
            }
        })
    }

    fn modify(&self, update: impl FnOnce(&mut DownloadProgress) -> bool) -> bool {
        self.progress.send_if_modified(update)
    }
}

impl Default for ProgressTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ProgressTracker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProgressTracker")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;

    const WAIT: Duration = Duration::from_secs(2);

    fn assert_send_sync_clone<T: Send + Sync + Clone>() {}

    async fn wait_for_change(receiver: &mut watch::Receiver<DownloadProgress>) {
        timeout(WAIT, receiver.changed())
            .await
            .expect("timed out waiting for a progress notification")
            .expect("progress channel closed unexpectedly");
    }

    #[test]
    fn default_snapshot_is_queued_and_zeroed() {
        assert_send_sync_clone::<ProgressTracker>();

        let tracker = ProgressTracker::new();
        let snapshot = tracker.snapshot();

        assert_eq!(snapshot.stage, ProgressStage::Queued);
        assert_eq!(snapshot.total_bytes, 0);
        assert_eq!(snapshot.completed_bytes, 0);
        assert_eq!(snapshot.active_connections, 0);
        assert_eq!(snapshot.retry_count, 0);
        assert_eq!(snapshot.source_switches, 0);
        assert_eq!(snapshot, DownloadProgress::default());
        assert_eq!(ProgressTracker::default().snapshot(), snapshot);
    }

    #[test]
    fn clones_share_the_latest_snapshot() {
        let tracker = ProgressTracker::new();
        let clone = tracker.clone();

        assert!(clone.set_stage(ProgressStage::Probing));
        assert!(tracker.set_total_bytes(4096));
        assert!(tracker.set_completed_bytes(1024));

        let snapshot = clone.snapshot();
        assert_eq!(snapshot.stage, ProgressStage::Probing);
        assert_eq!(snapshot.total_bytes, 4096);
        assert_eq!(snapshot.completed_bytes, 1024);
    }

    #[test]
    fn stage_and_counter_updates_work() {
        let tracker = ProgressTracker::new();

        assert!(!tracker.set_stage(ProgressStage::Queued));
        for stage in [
            ProgressStage::Probing,
            ProgressStage::Downloading,
            ProgressStage::Verifying,
            ProgressStage::Committing,
            ProgressStage::Completed,
            ProgressStage::Failed,
        ] {
            assert!(tracker.set_stage(stage));
            assert_eq!(tracker.snapshot().stage, stage);
        }

        assert!(tracker.set_total_bytes(10_000));
        assert!(tracker.set_completed_bytes(2_000));
        assert!(tracker.advance_completed_bytes(500));
        assert!(tracker.record_retry());
        assert!(tracker.record_retry());
        assert!(tracker.record_source_switch());
        assert!(tracker.set_active_connections(4));
        assert!(tracker.increment_active_connections());
        assert!(tracker.decrement_active_connections());

        let snapshot = tracker.snapshot();
        assert_eq!(snapshot.total_bytes, 10_000);
        assert_eq!(snapshot.completed_bytes, 2_500);
        assert_eq!(snapshot.active_connections, 4);
        assert_eq!(snapshot.retry_count, 2);
        assert_eq!(snapshot.source_switches, 1);
    }

    #[test]
    fn monotonic_counters_never_decrease() {
        let tracker = ProgressTracker::new();

        assert!(tracker.set_completed_bytes(100));
        assert!(!tracker.set_completed_bytes(50));
        assert!(!tracker.advance_completed_bytes(0));
        assert_eq!(tracker.snapshot().completed_bytes, 100);

        assert!(tracker.advance_completed_bytes(25));
        assert_eq!(tracker.snapshot().completed_bytes, 125);

        assert!(tracker.record_retry());
        assert!(tracker.record_source_switch());
        assert!(tracker.set_stage(ProgressStage::Downloading));
        assert!(tracker.set_stage(ProgressStage::Verifying));
        let snapshot = tracker.snapshot();
        assert_eq!(snapshot.retry_count, 1);
        assert_eq!(snapshot.source_switches, 1);
    }

    #[test]
    fn active_connections_are_a_gauge() {
        let tracker = ProgressTracker::new();

        assert!(tracker.increment_active_connections());
        assert_eq!(tracker.snapshot().active_connections, 1);
        assert!(tracker.set_active_connections(8));
        assert!(tracker.decrement_active_connections());
        assert_eq!(tracker.snapshot().active_connections, 7);
        assert!(tracker.set_active_connections(0));
        assert!(!tracker.decrement_active_connections());
        assert_eq!(tracker.snapshot().active_connections, 0);
    }

    #[test]
    fn saturating_updates_clamp_at_numeric_limits() {
        let tracker = ProgressTracker::new();

        assert!(tracker.set_completed_bytes(u64::MAX - 5));
        assert!(tracker.advance_completed_bytes(10));
        assert_eq!(tracker.snapshot().completed_bytes, u64::MAX);
        assert!(!tracker.advance_completed_bytes(1));
        assert_eq!(tracker.snapshot().completed_bytes, u64::MAX);

        assert!(tracker.set_active_connections(u64::MAX));
        assert!(!tracker.increment_active_connections());
        assert_eq!(tracker.snapshot().active_connections, u64::MAX);

        let seeded = ProgressTracker {
            progress: watch::Sender::new(DownloadProgress {
                retry_count: u64::MAX,
                source_switches: u64::MAX,
                ..DownloadProgress::default()
            }),
        };
        assert!(!seeded.record_retry());
        assert!(!seeded.record_source_switch());
        assert_eq!(seeded.snapshot().retry_count, u64::MAX);
        assert_eq!(seeded.snapshot().source_switches, u64::MAX);
    }

    #[tokio::test]
    async fn multiple_subscribers_receive_snapshot_updates() {
        let tracker = ProgressTracker::new();
        let mut first = tracker.subscribe();
        let mut second = tracker.subscribe();

        assert_eq!(*first.borrow(), tracker.snapshot());
        assert_eq!(*second.borrow(), tracker.snapshot());

        assert!(tracker.set_stage(ProgressStage::Downloading));
        assert!(tracker.set_total_bytes(8192));
        assert!(tracker.advance_completed_bytes(2048));

        wait_for_change(&mut first).await;
        wait_for_change(&mut second).await;

        let expected = tracker.snapshot();
        assert_eq!(*first.borrow_and_update(), expected);
        assert_eq!(*second.borrow_and_update(), expected);
        assert_eq!(expected.stage, ProgressStage::Downloading);
        assert_eq!(expected.total_bytes, 8192);
        assert_eq!(expected.completed_bytes, 2048);

        assert!(tracker.record_retry());
        wait_for_change(&mut first).await;
        wait_for_change(&mut second).await;
        assert_eq!(first.borrow_and_update().retry_count, 1);
        assert_eq!(second.borrow_and_update().retry_count, 1);
    }

    #[tokio::test]
    async fn watch_coalesces_unpolled_intermediate_updates() {
        let tracker = ProgressTracker::new();
        let mut receiver = tracker.subscribe();

        assert!(tracker.set_stage(ProgressStage::Probing));
        assert!(tracker.set_stage(ProgressStage::Downloading));
        assert!(tracker.advance_completed_bytes(64));

        wait_for_change(&mut receiver).await;
        let snapshot = *receiver.borrow_and_update();
        assert_eq!(snapshot.stage, ProgressStage::Downloading);
        assert_eq!(snapshot.completed_bytes, 64);
    }

    #[tokio::test]
    async fn unchanged_snapshots_do_not_notify() {
        let tracker = ProgressTracker::new();
        let mut receiver = tracker.subscribe();

        assert!(!tracker.set_stage(ProgressStage::Queued));
        assert!(!tracker.set_total_bytes(0));
        assert!(!tracker.set_completed_bytes(0));
        assert!(!tracker.advance_completed_bytes(0));
        assert!(!tracker.set_active_connections(0));
        assert!(!tracker.decrement_active_connections());

        assert!(
            timeout(Duration::from_millis(20), receiver.changed())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn tracking_debug_reports_only_the_snapshot() {
        let tracker = ProgressTracker::new();
        assert!(tracker.set_stage(ProgressStage::Verifying));

        let rendered = format!("{tracker:?}");
        assert!(rendered.contains("ProgressTracker"));
        assert!(rendered.contains("Verifying"));
    }
}
