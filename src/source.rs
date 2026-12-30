//! Per-source health tracking and deterministic mirror selection.

// The module is private until the range downloader consumes it.
#![allow(dead_code)]

use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::error::{DownloadError, DownloadErrorKind};

const DEFAULT_FAILURE_THRESHOLD: u32 = 3;
const DEFAULT_INITIAL_COOLDOWN: Duration = Duration::from_secs(5);
const DEFAULT_MAX_COOLDOWN: Duration = Duration::from_secs(5 * 60);
const MAX_FAILURE_THRESHOLD: u32 = 100;
const MAX_COOLDOWN: Duration = Duration::from_secs(60 * 60);

const SOURCE_INDEX_OUT_OF_RANGE: &str = "source_index_out_of_range";
const SOURCE_POOL_POISONED: &str = "source_pool_poisoned";
const SOURCE_POOL_ALLOCATION_FAILED: &str = "source_pool_allocation_failed";

/// Validated policy for cooling down failing sources.
///
/// A source remains available while its consecutive failure count is below
/// [`failure_threshold`](Self::failure_threshold). Reaching the threshold applies
/// [`initial_cooldown`](Self::initial_cooldown). Each additional consecutive failure doubles the
/// cooldown, capped at [`max_cooldown`](Self::max_cooldown).
///
/// The default policy uses a threshold of 3 failures, an initial cooldown of 5 seconds, and a
/// maximum cooldown of 5 minutes. The threshold must be in `1..=100`, the initial cooldown must
/// be nonzero, and the maximum cooldown must be at least the initial cooldown and at most one
/// hour.
///
/// Cooldown arithmetic is checked and saturated at `max_cooldown`. If adding a cooldown to a
/// caller-supplied [`Instant`] overflows, the source remains unavailable until a successful
/// request resets it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceHealthPolicy {
    /// Number of consecutive failures that activates a cooldown.
    pub failure_threshold: u32,
    /// Cooldown applied when the failure count first reaches the threshold.
    pub initial_cooldown: Duration,
    /// Upper bound for exponential cooldown growth.
    pub max_cooldown: Duration,
}

impl Default for SourceHealthPolicy {
    fn default() -> Self {
        Self {
            failure_threshold: DEFAULT_FAILURE_THRESHOLD,
            initial_cooldown: DEFAULT_INITIAL_COOLDOWN,
            max_cooldown: DEFAULT_MAX_COOLDOWN,
        }
    }
}

impl SourceHealthPolicy {
    /// Validates the failure threshold and cooldown bounds.
    ///
    /// Invalid policies return a sanitized [`DownloadError`] with kind
    /// [`DownloadErrorKind::Validation`] and one of these stable reason codes:
    /// `source_failure_threshold_out_of_range`, `source_initial_cooldown_out_of_range`,
    /// `source_max_cooldown_out_of_range`, or `source_max_cooldown_below_initial`.
    pub fn validate(&self) -> Result<(), DownloadError> {
        if self.failure_threshold == 0 || self.failure_threshold > MAX_FAILURE_THRESHOLD {
            return Err(validation_error("source_failure_threshold_out_of_range"));
        }

        if self.initial_cooldown.is_zero() || self.initial_cooldown > MAX_COOLDOWN {
            return Err(validation_error("source_initial_cooldown_out_of_range"));
        }

        if self.max_cooldown > MAX_COOLDOWN {
            return Err(validation_error("source_max_cooldown_out_of_range"));
        }

        if self.max_cooldown < self.initial_cooldown {
            return Err(validation_error("source_max_cooldown_below_initial"));
        }

        Ok(())
    }
}

/// Thread-safe health tracker for a fixed pool of numeric source indices.
///
/// The pool stores only per-index failure counts, cooldown deadlines, and a round-robin cursor. It
/// never stores URLs, headers, tokens, or error text. Callers supply the current [`Instant`] to
/// every time-dependent operation; the pool never reads the system clock.
///
/// [`next_source`](Self::next_source) scans from the cursor and returns the first currently
/// available source, then advances past it. If all sources are cooling down, it returns `None`
/// without moving the cursor.
#[derive(Debug)]
pub struct SourcePool {
    policy: SourceHealthPolicy,
    source_count: usize,
    state: Mutex<PoolState>,
}

impl SourcePool {
    /// Creates a pool containing `source_count` healthy sources.
    ///
    /// The policy is validated before any state is allocated. A zero-source pool is valid and
    /// always returns `None` from [`next_source`](Self::next_source).
    ///
    /// An invalid policy returns the same sanitized error as
    /// [`SourceHealthPolicy::validate`]. Allocation failure returns
    /// [`DownloadErrorKind::Internal`] with reason code `source_pool_allocation_failed`.
    pub fn new(policy: SourceHealthPolicy, source_count: usize) -> Result<Self, DownloadError> {
        policy.validate()?;

        let mut sources = Vec::new();
        sources.try_reserve_exact(source_count).map_err(|_| {
            DownloadError::new(DownloadErrorKind::Internal, SOURCE_POOL_ALLOCATION_FAILED)
        })?;
        sources.resize(source_count, SourceState::new());

        Ok(Self {
            policy,
            source_count,
            state: Mutex::new(PoolState { sources, cursor: 0 }),
        })
    }

    /// Returns the validated policy used by this pool.
    #[must_use]
    pub fn policy(&self) -> &SourceHealthPolicy {
        &self.policy
    }

    /// Returns the number of sources in the pool.
    #[must_use]
    pub const fn source_count(&self) -> usize {
        self.source_count
    }

    /// Records a successful request for `index` at `now`.
    ///
    /// Success unconditionally clears the source's consecutive failure count and cooldown. It
    /// takes effect even if `now` is before the recorded cooldown deadline.
    ///
    /// An out-of-range index returns [`DownloadErrorKind::Input`] with reason code
    /// `source_index_out_of_range`. A poisoned mutex returns [`DownloadErrorKind::Internal`] with
    /// reason code `source_pool_poisoned`.
    pub fn record_success(&self, index: usize, _now: Instant) -> Result<(), DownloadError> {
        let index = self.validate_index(index)?;
        let mut state = self.lock_state()?;
        let source = &mut state.sources[index];
        source.consecutive_failures = 0;
        source.cooldown = Cooldown::None;
        Ok(())
    }

    /// Records a failed request for `index` at `now`.
    ///
    /// Below the failure threshold the source remains available. When the threshold is reached,
    /// the source cools down for the initial cooldown. Further failures while cooling down, or
    /// after the cooldown has expired without an intervening success, each double the previous
    /// delay up to the configured maximum and renew the deadline from `now`.
    ///
    /// A failure during an existing cooldown never shortens the current deadline. Once `now`
    /// reaches the deadline, the source is available again without resetting its failure streak;
    /// a subsequent failure immediately applies the next larger cooldown. Failure counts saturate
    /// at [`u32::MAX`].
    ///
    /// An out-of-range index returns [`DownloadErrorKind::Input`] with reason code
    /// `source_index_out_of_range`. A poisoned mutex returns [`DownloadErrorKind::Internal`] with
    /// reason code `source_pool_poisoned`.
    pub fn record_failure(&self, index: usize, now: Instant) -> Result<(), DownloadError> {
        let index = self.validate_index(index)?;
        let mut state = self.lock_state()?;
        let source = &mut state.sources[index];
        source.consecutive_failures = source.consecutive_failures.saturating_add(1);

        if source.consecutive_failures >= self.policy.failure_threshold {
            let delay = cooldown_for_failures(&self.policy, source.consecutive_failures);
            let deadline = Cooldown::after(now, delay);
            source.cooldown = source.cooldown.later(deadline);
        }

        Ok(())
    }

    /// Returns whether `index` is available at `now`.
    ///
    /// A source is unavailable while `now` is strictly before its cooldown deadline. It becomes
    /// available exactly at the deadline. It also becomes available immediately after a recorded
    /// success.
    ///
    /// An out-of-range index returns [`DownloadErrorKind::Input`] with reason code
    /// `source_index_out_of_range`. A poisoned mutex returns [`DownloadErrorKind::Internal`] with
    /// reason code `source_pool_poisoned`.
    pub fn is_available(&self, index: usize, now: Instant) -> Result<bool, DownloadError> {
        let index = self.validate_index(index)?;
        let state = self.lock_state()?;
        Ok(state.sources[index].is_available(now))
    }

    /// Returns the number of sources available at `now`.
    ///
    /// A poisoned mutex returns [`DownloadErrorKind::Internal`] with reason code
    /// `source_pool_poisoned`.
    pub fn available_count(&self, now: Instant) -> Result<usize, DownloadError> {
        let state = self.lock_state()?;
        Ok(state
            .sources
            .iter()
            .filter(|source| source.is_available(now))
            .count())
    }

    /// Returns the next available source in round-robin order.
    ///
    /// The scan starts at the current cursor, skips sources that are cooling down at `now`, and
    /// returns the first healthy source. The cursor then advances to the slot immediately after
    /// the selected index, ensuring repeated calls rotate through all healthy sources. Calls that
    /// find every source cooling down return `None` and leave the cursor unchanged.
    ///
    /// A poisoned mutex returns [`DownloadErrorKind::Internal`] with reason code
    /// `source_pool_poisoned`.
    pub fn next_source(&self, now: Instant) -> Result<Option<usize>, DownloadError> {
        let mut state = self.lock_state()?;
        let count = state.sources.len();
        if count == 0 {
            return Ok(None);
        }

        let start = state.cursor % count;
        for offset in 0..count {
            let index = (start + offset) % count;
            if state.sources[index].is_available(now) {
                state.cursor = if index + 1 == count { 0 } else { index + 1 };
                return Ok(Some(index));
            }
        }

        Ok(None)
    }

    /// Returns all sources available at `now` in current round-robin order.
    ///
    /// The returned indices start at the current cursor and wrap around once, matching the scan
    /// order used by [`next_source`](Self::next_source). This method does not advance the cursor.
    ///
    /// A poisoned mutex returns [`DownloadErrorKind::Internal`] with reason code
    /// `source_pool_poisoned`. Allocation failure returns [`DownloadErrorKind::Internal`] with
    /// reason code `source_pool_allocation_failed`.
    pub fn available_sources(&self, now: Instant) -> Result<Vec<usize>, DownloadError> {
        let state = self.lock_state()?;
        let count = state.sources.len();
        let mut available = Vec::new();
        available.try_reserve_exact(count).map_err(|_| {
            DownloadError::new(DownloadErrorKind::Internal, SOURCE_POOL_ALLOCATION_FAILED)
        })?;

        if count == 0 {
            return Ok(available);
        }

        let start = state.cursor % count;
        for offset in 0..count {
            let index = (start + offset) % count;
            if state.sources[index].is_available(now) {
                available.push(index);
            }
        }

        Ok(available)
    }

    fn validate_index(&self, index: usize) -> Result<usize, DownloadError> {
        if index >= self.source_count {
            Err(DownloadError::new(
                DownloadErrorKind::Input,
                SOURCE_INDEX_OUT_OF_RANGE,
            ))
        } else {
            Ok(index)
        }
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, PoolState>, DownloadError> {
        self.state
            .lock()
            .map_err(|_| DownloadError::new(DownloadErrorKind::Internal, SOURCE_POOL_POISONED))
    }
}

#[derive(Debug)]
struct PoolState {
    sources: Vec<SourceState>,
    cursor: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SourceState {
    consecutive_failures: u32,
    cooldown: Cooldown,
}

impl SourceState {
    const fn new() -> Self {
        Self {
            consecutive_failures: 0,
            cooldown: Cooldown::None,
        }
    }

    fn is_available(self, now: Instant) -> bool {
        !self.cooldown.is_active(now)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Cooldown {
    None,
    Until(Instant),
    Indefinite,
}

impl Cooldown {
    fn after(now: Instant, delay: Duration) -> Self {
        match now.checked_add(delay) {
            Some(deadline) => Self::Until(deadline),
            None => Self::Indefinite,
        }
    }

    fn is_active(self, now: Instant) -> bool {
        match self {
            Self::None => false,
            Self::Until(deadline) => now < deadline,
            Self::Indefinite => true,
        }
    }

    fn later(self, other: Self) -> Self {
        match (self, other) {
            (Self::Indefinite, _) | (_, Self::Indefinite) => Self::Indefinite,
            (Self::Until(left), Self::Until(right)) => Self::Until(left.max(right)),
            (Self::Until(deadline), Self::None) | (Self::None, Self::Until(deadline)) => {
                Self::Until(deadline)
            }
            (Self::None, Self::None) => Self::None,
        }
    }
}

fn cooldown_for_failures(policy: &SourceHealthPolicy, consecutive_failures: u32) -> Duration {
    let mut cooldown = policy.initial_cooldown;
    let mut remaining_doublings = consecutive_failures.saturating_sub(policy.failure_threshold);

    while remaining_doublings > 0 && cooldown < policy.max_cooldown {
        cooldown = cooldown
            .checked_mul(2)
            .map_or(policy.max_cooldown, |next| next.min(policy.max_cooldown));
        remaining_doublings -= 1;
    }

    cooldown.min(policy.max_cooldown)
}

fn validation_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, reason_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn policy(
        failure_threshold: u32,
        initial_seconds: u64,
        max_seconds: u64,
    ) -> SourceHealthPolicy {
        SourceHealthPolicy {
            failure_threshold,
            initial_cooldown: Duration::from_secs(initial_seconds),
            max_cooldown: Duration::from_secs(max_seconds),
        }
    }

    fn assert_validation_error(policy: SourceHealthPolicy, expected: &str) {
        let error = policy.validate().unwrap_err();
        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), expected);
        assert_eq!(error.to_string(), format!("validation: {expected}"));
    }

    #[test]
    fn defaults_and_valid_boundaries_pass_validation() {
        let default = SourceHealthPolicy::default();
        assert_eq!(default.failure_threshold, 3);
        assert_eq!(default.initial_cooldown, Duration::from_secs(5));
        assert_eq!(default.max_cooldown, Duration::from_secs(5 * 60));
        assert_eq!(default.validate(), Ok(()));

        let minimum = SourceHealthPolicy {
            failure_threshold: 1,
            initial_cooldown: Duration::from_nanos(1),
            max_cooldown: Duration::from_nanos(1),
        };
        assert_eq!(minimum.validate(), Ok(()));

        let maximum = SourceHealthPolicy {
            failure_threshold: MAX_FAILURE_THRESHOLD,
            initial_cooldown: MAX_COOLDOWN,
            max_cooldown: MAX_COOLDOWN,
        };
        assert_eq!(maximum.validate(), Ok(()));
    }

    #[test]
    fn invalid_policies_return_stable_validation_errors() {
        assert_validation_error(policy(0, 10, 60), "source_failure_threshold_out_of_range");
        assert_validation_error(
            policy(MAX_FAILURE_THRESHOLD + 1, 10, 60),
            "source_failure_threshold_out_of_range",
        );
        assert_validation_error(policy(1, 0, 60), "source_initial_cooldown_out_of_range");
        assert_validation_error(
            SourceHealthPolicy {
                failure_threshold: 1,
                initial_cooldown: MAX_COOLDOWN + Duration::from_nanos(1),
                max_cooldown: MAX_COOLDOWN,
            },
            "source_initial_cooldown_out_of_range",
        );
        assert_validation_error(
            SourceHealthPolicy {
                failure_threshold: 1,
                initial_cooldown: Duration::from_secs(10),
                max_cooldown: MAX_COOLDOWN + Duration::from_nanos(1),
            },
            "source_max_cooldown_out_of_range",
        );
        assert_validation_error(policy(1, 10, 9), "source_max_cooldown_below_initial");
        assert_validation_error(policy(1, 10, 0), "source_max_cooldown_below_initial");
    }

    #[test]
    fn failures_below_threshold_stay_available_and_threshold_starts_cooldown() {
        let base = Instant::now();
        let pool = SourcePool::new(policy(3, 10, 60), 1).unwrap();

        pool.record_failure(0, base).unwrap();
        assert!(pool.is_available(0, base).unwrap());
        assert_eq!(pool.next_source(base).unwrap(), Some(0));

        let second = base + Duration::from_secs(1);
        pool.record_failure(0, second).unwrap();
        assert!(pool.is_available(0, second).unwrap());

        let threshold = base + Duration::from_secs(2);
        pool.record_failure(0, threshold).unwrap();
        let deadline = threshold + Duration::from_secs(10);
        assert!(
            !pool
                .is_available(0, deadline - Duration::from_nanos(1))
                .unwrap()
        );
        assert!(pool.is_available(0, deadline).unwrap());
    }

    #[test]
    fn cooldown_grows_exponentially_and_saturates_at_maximum() {
        let base = Instant::now();
        let pool = SourcePool::new(policy(2, 10, 25), 1).unwrap();

        pool.record_failure(0, base).unwrap();
        pool.record_failure(0, base).unwrap();
        assert!(
            !pool
                .is_available(0, base + Duration::from_secs(10) - Duration::from_nanos(1))
                .unwrap()
        );
        assert!(
            pool.is_available(0, base + Duration::from_secs(10))
                .unwrap()
        );

        let second_deadline = base + Duration::from_secs(30);
        pool.record_failure(0, base + Duration::from_secs(10))
            .unwrap();
        assert!(
            !pool
                .is_available(0, second_deadline - Duration::from_nanos(1))
                .unwrap()
        );
        assert!(pool.is_available(0, second_deadline).unwrap());

        let capped_deadline = base + Duration::from_secs(55);
        pool.record_failure(0, second_deadline).unwrap();
        assert!(
            !pool
                .is_available(0, capped_deadline - Duration::from_nanos(1))
                .unwrap()
        );
        assert!(pool.is_available(0, capped_deadline).unwrap());

        pool.record_failure(0, capped_deadline).unwrap();
        let final_deadline = capped_deadline + Duration::from_secs(25);
        assert!(
            !pool
                .is_available(0, final_deadline - Duration::from_nanos(1))
                .unwrap()
        );
        assert!(pool.is_available(0, final_deadline).unwrap());

        assert_eq!(
            cooldown_for_failures(&policy(2, 10, 25), u32::MAX),
            Duration::from_secs(25)
        );
    }

    #[test]
    fn failure_during_cooldown_renews_the_escalated_deadline_without_shortening_it() {
        let base = Instant::now();
        let pool = SourcePool::new(policy(1, 10, 40), 1).unwrap();

        pool.record_failure(0, base + Duration::from_secs(100))
            .unwrap();
        assert!(
            !pool
                .is_available(0, base + Duration::from_secs(109))
                .unwrap()
        );

        pool.record_failure(0, base).unwrap();
        assert!(
            !pool
                .is_available(0, base + Duration::from_secs(109))
                .unwrap()
        );
        assert!(
            pool.is_available(0, base + Duration::from_secs(110))
                .unwrap()
        );

        pool.record_failure(0, base + Duration::from_secs(110))
            .unwrap();
        let renewed = base + Duration::from_secs(150);
        assert!(
            !pool
                .is_available(0, renewed - Duration::from_nanos(1))
                .unwrap()
        );
        assert!(pool.is_available(0, renewed).unwrap());
    }

    #[test]
    fn success_resets_failures_and_cooldown() {
        let base = Instant::now();
        let pool = SourcePool::new(policy(2, 10, 40), 1).unwrap();

        pool.record_failure(0, base).unwrap();
        pool.record_failure(0, base).unwrap();
        assert!(!pool.is_available(0, base + Duration::from_secs(1)).unwrap());

        pool.record_success(0, base + Duration::from_secs(1))
            .unwrap();
        assert!(pool.is_available(0, base + Duration::from_secs(1)).unwrap());

        pool.record_failure(0, base + Duration::from_secs(2))
            .unwrap();
        assert!(pool.is_available(0, base + Duration::from_secs(2)).unwrap());
    }

    #[test]
    fn zero_one_and_many_sources_select_deterministically() {
        let base = Instant::now();
        let policy = policy(1, 10, 10);

        let empty = SourcePool::new(policy, 0).unwrap();
        assert_eq!(empty.source_count(), 0);
        assert_eq!(empty.available_count(base).unwrap(), 0);
        assert_eq!(empty.available_sources(base).unwrap(), Vec::<usize>::new());
        assert_eq!(empty.next_source(base).unwrap(), None);

        let single = SourcePool::new(policy, 1).unwrap();
        assert_eq!(single.next_source(base).unwrap(), Some(0));
        assert_eq!(single.next_source(base).unwrap(), Some(0));
        single.record_failure(0, base).unwrap();
        assert_eq!(single.next_source(base).unwrap(), None);

        let many = SourcePool::new(policy, 3).unwrap();
        assert_eq!(many.available_sources(base).unwrap(), vec![0, 1, 2]);
        assert_eq!(many.next_source(base).unwrap(), Some(0));
        assert_eq!(many.available_sources(base).unwrap(), vec![1, 2, 0]);
    }

    #[test]
    fn round_robin_skips_cooling_sources_without_starving_healthy_ones() {
        let base = Instant::now();
        let pool = SourcePool::new(policy(1, 10, 10), 3).unwrap();

        assert_eq!(pool.next_source(base).unwrap(), Some(0));
        assert_eq!(pool.next_source(base).unwrap(), Some(1));
        assert_eq!(pool.next_source(base).unwrap(), Some(2));
        assert_eq!(pool.next_source(base).unwrap(), Some(0));

        pool.record_failure(1, base).unwrap();
        assert_eq!(pool.available_count(base).unwrap(), 2);
        assert_eq!(pool.available_sources(base).unwrap(), vec![2, 0]);
        assert_eq!(pool.next_source(base).unwrap(), Some(2));
        assert_eq!(pool.next_source(base).unwrap(), Some(0));
        assert_eq!(pool.next_source(base).unwrap(), Some(2));
        assert_eq!(pool.next_source(base).unwrap(), Some(0));

        let recovered = base + Duration::from_secs(10);
        assert_eq!(pool.available_count(recovered).unwrap(), 3);
        assert_eq!(pool.next_source(recovered).unwrap(), Some(1));
    }

    #[test]
    fn all_cooling_sources_return_none_until_cooldown_expires() {
        let base = Instant::now();
        let pool = SourcePool::new(policy(1, 5, 5), 2).unwrap();
        pool.record_failure(0, base).unwrap();
        pool.record_failure(1, base).unwrap();

        assert_eq!(pool.available_count(base).unwrap(), 0);
        assert!(pool.available_sources(base).unwrap().is_empty());
        assert_eq!(pool.next_source(base).unwrap(), None);
        assert_eq!(
            pool.next_source(base + Duration::from_secs(4)).unwrap(),
            None
        );

        let recovered = base + Duration::from_secs(5);
        assert_eq!(pool.available_count(recovered).unwrap(), 2);
        assert_eq!(pool.next_source(recovered).unwrap(), Some(0));
    }

    #[test]
    fn source_health_is_independent_and_failure_counts_saturate() {
        let base = Instant::now();
        let pool = SourcePool::new(policy(1, 10, 10), 2).unwrap();
        pool.record_failure(0, base).unwrap();
        assert!(!pool.is_available(0, base).unwrap());
        assert!(pool.is_available(1, base).unwrap());

        {
            let mut state = pool.state.lock().unwrap();
            state.sources[0].consecutive_failures = u32::MAX;
        }
        pool.record_failure(0, base + Duration::from_secs(1))
            .unwrap();
        let state = pool.state.lock().unwrap();
        assert_eq!(state.sources[0].consecutive_failures, u32::MAX);
        assert_eq!(
            state.sources[0].cooldown,
            Cooldown::Until(base + Duration::from_secs(11))
        );
    }

    #[test]
    fn out_of_range_indices_return_stable_input_errors() {
        let base = Instant::now();
        let pool = SourcePool::new(policy(1, 10, 10), 2).unwrap();

        for index in [2, usize::MAX] {
            let errors = [
                pool.record_success(index, base).unwrap_err(),
                pool.record_failure(index, base).unwrap_err(),
                pool.is_available(index, base).unwrap_err(),
            ];

            for error in errors {
                assert_eq!(error.kind(), DownloadErrorKind::Input);
                assert_eq!(error.reason_code(), "source_index_out_of_range");
                assert_eq!(error.to_string(), "input: source_index_out_of_range");
            }
        }
    }

    #[test]
    fn poisoned_mutex_returns_stable_internal_errors() {
        let base = Instant::now();
        let pool = SourcePool::new(policy(1, 10, 10), 1).unwrap();
        let poisoned = catch_unwind(AssertUnwindSafe(|| {
            let _state = pool.state.lock().unwrap();
            panic!("intentional poison");
        }));
        assert!(poisoned.is_err());

        let errors = [
            pool.record_success(0, base).unwrap_err(),
            pool.record_failure(0, base).unwrap_err(),
            pool.is_available(0, base).unwrap_err(),
            pool.available_count(base).unwrap_err(),
            pool.next_source(base).unwrap_err(),
            pool.available_sources(base).unwrap_err(),
        ];

        for error in errors {
            assert_eq!(error.kind(), DownloadErrorKind::Internal);
            assert_eq!(error.reason_code(), "source_pool_poisoned");
            assert_eq!(error.to_string(), "internal: source_pool_poisoned");
        }
    }

    #[test]
    fn overflowing_deadline_stays_unavailable_until_success() {
        let base = Instant::now();
        assert_eq!(Cooldown::after(base, Duration::MAX), Cooldown::Indefinite);
        assert!(Cooldown::Indefinite.is_active(base));

        let pool = SourcePool::new(policy(1, 10, 10), 1).unwrap();
        pool.state.lock().unwrap().sources[0].cooldown = Cooldown::Indefinite;
        assert!(!pool.is_available(0, base).unwrap());
        assert_eq!(pool.next_source(base).unwrap(), None);
        pool.record_success(0, base).unwrap();
        assert!(pool.is_available(0, base).unwrap());
    }

    #[test]
    fn pool_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SourcePool>();
    }
}
