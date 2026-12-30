//! Retry scheduling and exponential backoff.
//!
//! [`RetrySchedule`] records failed attempts and decides whether another attempt is allowed. The
//! first recorded failure represents the initial attempt, so `max_attempts` includes that initial
//! attempt. Exhaustion is returned explicitly as [`RetryDecision::Exhausted`] rather than as a
//! [`DownloadError`].
//!
//! Backoff calculations use saturation at `max_backoff` and never read the system clock. Callers
//! supply the current time when an absolute `Retry-After` date must be resolved.

use std::time::{Duration, SystemTime};

use crate::config::RetryPolicy;
use crate::error::DownloadError;
use crate::parse::RetryAfter as ParsedRetryAfter;

/// Maximum fixed-point jitter sample.
///
/// Samples range from `0` through this value, representing from zero through the full configured
/// [`RetryPolicy::jitter_percent`].
pub const MAX_JITTER_SAMPLE: u16 = 10_000;

const JITTER_SCALE: u128 = MAX_JITTER_SAMPLE as u128;
const NANOS_PER_SECOND: u128 = 1_000_000_000;

/// A parsed `Retry-After` value used by [`RetrySchedule`].
///
/// Relative delays are independent of the caller's clock. Absolute dates are resolved only when
/// [`RetryAfter::remaining_delay`] or a schedule method receives a caller-supplied current time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetryAfter {
    /// A relative delay in seconds.
    Delay(Duration),
    /// An absolute UTC date from an IMF-fixdate HTTP date.
    Date(SystemTime),
}

impl RetryAfter {
    /// Computes the remaining delay relative to `now`.
    ///
    /// Relative delays are returned unchanged. Dates at or before `now` yield [`Duration::ZERO`].
    /// This method never reads the system clock.
    #[must_use]
    pub fn remaining_delay(self, now: SystemTime) -> Duration {
        match self {
            Self::Delay(delay) => delay,
            Self::Date(date) => date.duration_since(now).unwrap_or(Duration::ZERO),
        }
    }

    /// Converts the crate's parsed `Retry-After` representation into a public retry hint.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn from_parsed(parsed: ParsedRetryAfter) -> Self {
        match parsed {
            ParsedRetryAfter::Delay(delay) => Self::Delay(delay),
            ParsedRetryAfter::Date(date) => Self::Date(date),
        }
    }
}

/// Decision returned after recording one failed attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum RetryDecision {
    /// Another attempt is allowed after the given delay.
    Retry {
        /// Delay to observe before starting the next attempt.
        delay: Duration,
    },
    /// No attempts remain, including the initial attempt.
    Exhausted,
}

impl RetryDecision {
    /// Returns the retry delay, or `None` when the schedule is exhausted.
    #[must_use]
    pub fn delay(self) -> Option<Duration> {
        match self {
            Self::Retry { delay } => Some(delay),
            Self::Exhausted => None,
        }
    }

    /// Returns `true` when another attempt is allowed.
    #[must_use]
    pub fn is_retry(self) -> bool {
        matches!(self, Self::Retry { .. })
    }
}

/// Calculates a deterministic exponential backoff delay without jitter.
///
/// `retry_index` is zero-based: `0` selects the delay before the first retry,
/// `1` doubles it, and so on. The result is always capped at [`RetryPolicy::max_backoff`].
/// Arithmetic is checked and saturated so extreme inputs cannot panic or wrap.
#[must_use]
pub fn calculate_backoff(policy: &RetryPolicy, retry_index: u32) -> Duration {
    let cap = policy.max_backoff;
    let mut delay = policy.initial_backoff.min(cap);

    if delay.is_zero() {
        return delay;
    }

    let mut remaining = retry_index;
    while remaining > 0 && delay < cap {
        delay = match delay.checked_mul(2) {
            Some(next) => next.min(cap),
            None => return cap,
        };
        remaining -= 1;
    }

    delay
}

/// Calculates an exponential backoff delay with deterministic jitter input.
///
/// `jitter_sample` is a fixed-point value in `0..=10000`. A value of `0` applies no additional
/// delay, while [`MAX_JITTER_SAMPLE`] applies the full configured `jitter_percent`. Larger values
/// are treated as [`MAX_JITTER_SAMPLE`].
///
/// Jitter is additive and bounded: the unconstrained result lies between the base delay and
/// `base * (1 + jitter_percent / 100)`, and the final result is capped at
/// [`RetryPolicy::max_backoff`]. A zero `jitter_percent` disables jitter.
#[must_use]
pub fn calculate_backoff_with_jitter(
    policy: &RetryPolicy,
    retry_index: u32,
    jitter_sample: u16,
) -> Duration {
    let base = calculate_backoff(policy, retry_index);
    if policy.jitter_percent == 0 || jitter_sample == 0 || base.is_zero() {
        return base;
    }

    let percent = u128::from(policy.jitter_percent.min(100));
    let sample = u128::from(jitter_sample.min(MAX_JITTER_SAMPLE));
    let base_nanos = base.as_nanos();
    let extra_nanos =
        base_nanos.saturating_mul(percent).saturating_mul(sample) / (100 * JITTER_SCALE);
    let total_nanos = base_nanos
        .saturating_add(extra_nanos)
        .min(policy.max_backoff.as_nanos());

    duration_from_nanos(total_nanos, policy.max_backoff)
}

/// Stateful retry schedule for one request.
///
/// The schedule starts with zero recorded failures. Each call to
/// [`record_failure`](Self::record_failure) records one failed attempt, with the first call
/// representing the initial attempt. Retries are allowed while the recorded failure count is
/// below [`RetryPolicy::max_attempts`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetrySchedule {
    policy: RetryPolicy,
    failed_attempts: u32,
}

impl RetrySchedule {
    /// Creates a schedule after validating `policy`.
    ///
    /// Invalid policies return the stable validation error produced by
    /// [`RetryPolicy::validate`].
    pub fn new(policy: RetryPolicy) -> Result<Self, DownloadError> {
        policy.validate()?;
        Ok(Self {
            policy,
            failed_attempts: 0,
        })
    }

    /// Returns the validated retry policy used by this schedule.
    #[must_use]
    pub const fn policy(&self) -> &RetryPolicy {
        &self.policy
    }

    /// Returns the number of failed attempts recorded so far.
    ///
    /// The count includes the initial attempt once its failure is recorded.
    #[must_use]
    pub const fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }

    /// Returns how many attempts remain, including any next retry.
    ///
    /// Before the initial attempt this equals `max_attempts`. It decreases by one for every
    /// recorded failure and never underflows.
    #[must_use]
    pub fn remaining_attempts(&self) -> u32 {
        self.policy
            .max_attempts
            .saturating_sub(self.failed_attempts)
    }

    /// Returns `true` when no attempts remain.
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.failed_attempts >= self.policy.max_attempts
    }

    /// Clears recorded failures so the schedule can be reused for a new request.
    pub fn reset(&mut self) {
        self.failed_attempts = 0;
    }

    /// Records one failed attempt and decides whether another attempt is allowed.
    ///
    /// If `retry_after` is present, its remaining delay is honored instead of exponential backoff
    /// and jitter. The delay is clamped to [`RetryPolicy::max_backoff`]; dates at or before `now`
    /// become zero. When no hint is present, jitter uses `fastrand`, which provides non-security
    /// randomness only.
    ///
    /// This method never reads the system clock. `now` is used solely to resolve an absolute
    /// [`RetryAfter::Date`].
    pub fn record_failure(
        &mut self,
        retry_after: Option<RetryAfter>,
        now: SystemTime,
    ) -> RetryDecision {
        if self.is_exhausted() {
            return RetryDecision::Exhausted;
        }

        let jitter_sample = if retry_after.is_none() && self.policy.jitter_percent > 0 {
            fastrand::u16(..=MAX_JITTER_SAMPLE)
        } else {
            0
        };

        self.record_failure_with_jitter_sample(retry_after, now, jitter_sample)
    }

    /// Records one failed attempt using a caller-supplied deterministic jitter sample.
    ///
    /// This is the pure scheduling path used by tests and simulations. `jitter_sample` uses the
    /// same fixed-point scale documented by [`calculate_backoff_with_jitter`]: `0` applies no
    /// jitter and [`MAX_JITTER_SAMPLE`] applies the full `jitter_percent`. The sample is ignored
    /// when `retry_after` is present, when jitter is disabled, or when no retry remains.
    pub fn record_failure_with_jitter_sample(
        &mut self,
        retry_after: Option<RetryAfter>,
        now: SystemTime,
        jitter_sample: u16,
    ) -> RetryDecision {
        if self.is_exhausted() {
            return RetryDecision::Exhausted;
        }

        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if self.failed_attempts >= self.policy.max_attempts {
            return RetryDecision::Exhausted;
        }

        let delay = match retry_after {
            Some(hint) => hint.remaining_delay(now).min(self.policy.max_backoff),
            None => {
                let retry_index = self.failed_attempts.saturating_sub(1);
                calculate_backoff_with_jitter(&self.policy, retry_index, jitter_sample)
            }
        };

        RetryDecision::Retry { delay }
    }
}

fn duration_from_nanos(total_nanos: u128, cap: Duration) -> Duration {
    if total_nanos >= cap.as_nanos() {
        return cap;
    }

    let seconds = total_nanos / NANOS_PER_SECOND;
    let subsecond_nanos = (total_nanos % NANOS_PER_SECOND) as u32;
    let seconds = u64::try_from(seconds).unwrap_or(u64::MAX);
    Duration::new(seconds, subsecond_nanos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::DownloadErrorKind;
    use crate::parse::parse_retry_after;
    use std::time::UNIX_EPOCH;

    fn policy(initial_ms: u64, max_ms: u64, max_attempts: u32, jitter_percent: u8) -> RetryPolicy {
        RetryPolicy {
            max_attempts,
            initial_backoff: Duration::from_millis(initial_ms),
            max_backoff: Duration::from_millis(max_ms),
            jitter_percent,
        }
    }

    #[test]
    fn backoff_grows_exponentially_and_saturates_at_max() {
        let policy = policy(100, 1_000, 4, 0);

        assert_eq!(calculate_backoff(&policy, 0), Duration::from_millis(100));
        assert_eq!(calculate_backoff(&policy, 1), Duration::from_millis(200));
        assert_eq!(calculate_backoff(&policy, 2), Duration::from_millis(400));
        assert_eq!(calculate_backoff(&policy, 3), Duration::from_millis(800));
        assert_eq!(calculate_backoff(&policy, 4), Duration::from_millis(1_000));
        assert_eq!(
            calculate_backoff(&policy, 100),
            Duration::from_millis(1_000)
        );
        assert_eq!(
            calculate_backoff(&policy, u32::MAX),
            Duration::from_millis(1_000)
        );
    }

    #[test]
    fn backoff_handles_unusual_policy_ordering_and_extreme_durations() {
        let inverted = policy(5_000, 1_000, 4, 0);
        assert_eq!(
            calculate_backoff(&inverted, 0),
            Duration::from_millis(1_000)
        );

        let extreme = RetryPolicy {
            max_attempts: 4,
            initial_backoff: Duration::from_nanos(1),
            max_backoff: Duration::MAX,
            jitter_percent: 100,
        };
        assert_eq!(calculate_backoff(&extreme, u32::MAX), Duration::MAX);

        let huge_initial = RetryPolicy {
            max_attempts: 4,
            initial_backoff: Duration::MAX,
            max_backoff: Duration::MAX,
            jitter_percent: 100,
        };
        assert_eq!(calculate_backoff(&huge_initial, u32::MAX), Duration::MAX);
        assert_eq!(
            calculate_backoff_with_jitter(&huge_initial, u32::MAX, u16::MAX),
            Duration::MAX
        );
    }

    #[test]
    fn zero_jitter_disables_all_random_variation() {
        let policy = policy(250, 30_000, 4, 0);

        for sample in [0, 1, 5_000, MAX_JITTER_SAMPLE, u16::MAX] {
            assert_eq!(
                calculate_backoff_with_jitter(&policy, 2, sample),
                Duration::from_millis(1_000)
            );
        }
    }

    #[test]
    fn one_hundred_percent_jitter_stays_within_bounds() {
        let policy = policy(100, 10_000, 4, 100);

        assert_eq!(
            calculate_backoff_with_jitter(&policy, 0, 0),
            Duration::from_millis(100)
        );
        assert_eq!(
            calculate_backoff_with_jitter(&policy, 0, 2_500),
            Duration::from_millis(125)
        );
        assert_eq!(
            calculate_backoff_with_jitter(&policy, 0, 5_000),
            Duration::from_millis(150)
        );
        assert_eq!(
            calculate_backoff_with_jitter(&policy, 0, MAX_JITTER_SAMPLE),
            Duration::from_millis(200)
        );
        assert_eq!(
            calculate_backoff_with_jitter(&policy, 0, u16::MAX),
            Duration::from_millis(200)
        );

        for sample in (0..=MAX_JITTER_SAMPLE).step_by(137) {
            let delay = calculate_backoff_with_jitter(&policy, 2, sample);
            assert!(delay >= Duration::from_millis(400));
            assert!(delay <= Duration::from_millis(800));
        }
    }

    #[test]
    fn jitter_is_clamped_to_max_backoff() {
        let policy = policy(100, 150, 4, 100);

        assert_eq!(
            calculate_backoff_with_jitter(&policy, 0, MAX_JITTER_SAMPLE),
            Duration::from_millis(150)
        );
        assert_eq!(
            calculate_backoff_with_jitter(&policy, 10, 0),
            Duration::from_millis(150)
        );
    }

    #[test]
    fn attempt_limit_includes_the_initial_attempt() {
        let mut schedule = RetrySchedule::new(policy(100, 1_000, 3, 0)).unwrap();

        assert_eq!(schedule.failed_attempts(), 0);
        assert_eq!(schedule.remaining_attempts(), 3);
        assert!(!schedule.is_exhausted());

        assert_eq!(
            schedule.record_failure_with_jitter_sample(None, UNIX_EPOCH, 0),
            RetryDecision::Retry {
                delay: Duration::from_millis(100)
            }
        );
        assert_eq!(schedule.failed_attempts(), 1);
        assert_eq!(schedule.remaining_attempts(), 2);

        assert_eq!(
            schedule.record_failure_with_jitter_sample(None, UNIX_EPOCH, 0),
            RetryDecision::Retry {
                delay: Duration::from_millis(200)
            }
        );
        assert_eq!(schedule.failed_attempts(), 2);
        assert_eq!(schedule.remaining_attempts(), 1);

        let exhausted = schedule.record_failure_with_jitter_sample(None, UNIX_EPOCH, 0);
        assert_eq!(exhausted, RetryDecision::Exhausted);
        assert_eq!(exhausted.delay(), None);
        assert!(!exhausted.is_retry());
        assert_eq!(schedule.failed_attempts(), 3);
        assert_eq!(schedule.remaining_attempts(), 0);
        assert!(schedule.is_exhausted());

        assert_eq!(
            schedule.record_failure_with_jitter_sample(
                Some(RetryAfter::Delay(Duration::from_secs(1))),
                UNIX_EPOCH,
                MAX_JITTER_SAMPLE,
            ),
            RetryDecision::Exhausted
        );
        assert_eq!(schedule.failed_attempts(), 3);
    }

    #[test]
    fn single_attempt_policy_never_retries() {
        let mut schedule = RetrySchedule::new(policy(100, 1_000, 1, 20)).unwrap();

        let decision = schedule.record_failure(None, UNIX_EPOCH);
        assert_eq!(decision, RetryDecision::Exhausted);
        assert_eq!(schedule.failed_attempts(), 1);
        assert_eq!(schedule.remaining_attempts(), 0);
    }

    #[test]
    fn reset_clears_recorded_attempts() {
        let mut schedule = RetrySchedule::new(policy(100, 1_000, 2, 0)).unwrap();
        assert!(
            schedule
                .record_failure_with_jitter_sample(None, UNIX_EPOCH, 0)
                .is_retry()
        );

        schedule.reset();

        assert_eq!(schedule.failed_attempts(), 0);
        assert_eq!(schedule.remaining_attempts(), 2);
        assert!(!schedule.is_exhausted());
        assert_eq!(
            schedule.record_failure_with_jitter_sample(None, UNIX_EPOCH, 0),
            RetryDecision::Retry {
                delay: Duration::from_millis(100)
            }
        );
    }

    #[test]
    fn retry_after_seconds_overrides_backoff_and_is_clamped() {
        let mut schedule = RetrySchedule::new(policy(100, 500, 4, 100)).unwrap();

        let decision = schedule.record_failure_with_jitter_sample(
            Some(RetryAfter::Delay(Duration::from_millis(300))),
            UNIX_EPOCH,
            MAX_JITTER_SAMPLE,
        );
        assert_eq!(
            decision,
            RetryDecision::Retry {
                delay: Duration::from_millis(300)
            }
        );

        let mut schedule = RetrySchedule::new(policy(100, 500, 4, 100)).unwrap();
        let decision = schedule.record_failure_with_jitter_sample(
            Some(RetryAfter::Delay(Duration::MAX)),
            UNIX_EPOCH,
            MAX_JITTER_SAMPLE,
        );
        assert_eq!(
            decision,
            RetryDecision::Retry {
                delay: Duration::from_millis(500)
            }
        );
    }

    #[test]
    fn retry_after_zero_and_past_dates_become_zero() {
        let mut schedule = RetrySchedule::new(policy(100, 10_000, 4, 100)).unwrap();
        assert_eq!(
            schedule.record_failure_with_jitter_sample(
                Some(RetryAfter::Delay(Duration::ZERO)),
                UNIX_EPOCH,
                MAX_JITTER_SAMPLE,
            ),
            RetryDecision::Retry {
                delay: Duration::ZERO
            }
        );

        let mut schedule = RetrySchedule::new(policy(100, 10_000, 4, 100)).unwrap();
        let past = UNIX_EPOCH + Duration::from_secs(5);
        let now = UNIX_EPOCH + Duration::from_secs(20);
        assert_eq!(
            schedule.record_failure_with_jitter_sample(
                Some(RetryAfter::Date(past)),
                now,
                MAX_JITTER_SAMPLE,
            ),
            RetryDecision::Retry {
                delay: Duration::ZERO
            }
        );
    }

    #[test]
    fn retry_after_date_uses_caller_supplied_time() {
        let mut schedule = RetrySchedule::new(policy(100, 30_000, 4, 0)).unwrap();
        let retry_at = UNIX_EPOCH + Duration::from_secs(10);
        let now = UNIX_EPOCH + Duration::from_secs(3);

        assert_eq!(
            schedule.record_failure_with_jitter_sample(Some(RetryAfter::Date(retry_at)), now, 0,),
            RetryDecision::Retry {
                delay: Duration::from_secs(7)
            }
        );
    }

    #[test]
    fn parsed_retry_after_values_integrate_with_the_schedule() {
        let delay = parse_retry_after("120").unwrap();
        let delay_hint = RetryAfter::from_parsed(delay);
        let mut schedule = RetrySchedule::new(policy(250, 30_000, 4, 20)).unwrap();

        assert_eq!(
            schedule.record_failure_with_jitter_sample(
                Some(delay_hint),
                UNIX_EPOCH,
                MAX_JITTER_SAMPLE,
            ),
            RetryDecision::Retry {
                delay: Duration::from_secs(30)
            }
        );

        let date = parse_retry_after("Thu, 01 Jan 1970 00:00:10 GMT").unwrap();
        let date_hint = RetryAfter::from_parsed(date);
        let mut schedule = RetrySchedule::new(policy(250, 30_000, 4, 20)).unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(4);

        assert_eq!(
            schedule.record_failure_with_jitter_sample(Some(date_hint), now, MAX_JITTER_SAMPLE,),
            RetryDecision::Retry {
                delay: Duration::from_secs(6)
            }
        );
    }

    #[test]
    fn parsed_oversized_retry_after_is_clamped() {
        let parsed = parse_retry_after("18446744073709551615").unwrap();
        let hint = RetryAfter::from_parsed(parsed);
        let mut schedule = RetrySchedule::new(policy(250, 5_000, 4, 0)).unwrap();

        assert_eq!(
            schedule.record_failure_with_jitter_sample(Some(hint), UNIX_EPOCH, 0),
            RetryDecision::Retry {
                delay: Duration::from_secs(5)
            }
        );
    }

    #[test]
    fn schedule_uses_fastrand_only_when_jitter_is_enabled_without_retry_after() {
        let mut schedule = RetrySchedule::new(policy(100, 1_000, 4, 100)).unwrap();

        let retry = schedule.record_failure(None, UNIX_EPOCH);
        let delay = retry.delay().expect("a retry should remain");
        assert!(delay >= Duration::from_millis(100));
        assert!(delay <= Duration::from_millis(200));

        let mut schedule = RetrySchedule::new(policy(100, 1_000, 4, 0)).unwrap();
        assert_eq!(
            schedule.record_failure(None, UNIX_EPOCH),
            RetryDecision::Retry {
                delay: Duration::from_millis(100)
            }
        );
    }

    #[test]
    fn invalid_policy_exposes_stable_validation_code() {
        let error = RetrySchedule::new(policy(100, 1_000, 0, 0)).unwrap_err();

        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "retry_max_attempts_out_of_range");
        assert_eq!(
            error.to_string(),
            "validation: retry_max_attempts_out_of_range"
        );
    }

    #[test]
    fn decision_helpers_report_delay_and_retry_state() {
        let retry = RetryDecision::Retry {
            delay: Duration::from_millis(25),
        };
        assert!(retry.is_retry());
        assert_eq!(retry.delay(), Some(Duration::from_millis(25)));
        assert!(!RetryDecision::Exhausted.is_retry());
        assert_eq!(RetryDecision::Exhausted.delay(), None);
    }
}
