//! Validated configuration types for download operations.

use std::time::Duration;

use crate::error::{DownloadError, DownloadErrorKind};

const MAX_CONNECTIONS: usize = 1024;
const MAX_TIMEOUT: Duration = Duration::from_secs(60 * 60);
const MIN_PIECE_SIZE: u64 = 16 * 1024;
const MAX_PIECE_SIZE: u64 = 256 * 1024 * 1024;
const MAX_RETRY_ATTEMPTS: u32 = 20;
const MIN_INITIAL_BACKOFF: Duration = Duration::from_millis(1);
const MAX_INITIAL_BACKOFF: Duration = Duration::from_secs(60);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(10 * 60);
const MAX_DISK_RESERVE_PERCENT: u8 = 50;

fn validation_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, reason_code)
}

/// Limits on concurrent network connections.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionLimits {
    /// Maximum number of concurrent connections across the downloader.
    ///
    /// Defaults to 64 and must be in `1..=1024`.
    pub max_total: usize,
    /// Maximum number of concurrent connections for one download.
    ///
    /// Defaults to 8 and must be in `1..=max_total`.
    pub max_per_download: usize,
    /// Maximum number of concurrent connections to one origin.
    ///
    /// Defaults to 16 and must be in `1..=max_total`.
    pub max_per_origin: usize,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_total: 64,
            max_per_download: 8,
            max_per_origin: 16,
        }
    }
}

impl ConnectionLimits {
    /// Validates all connection limits.
    pub fn validate(&self) -> Result<(), DownloadError> {
        if self.max_total == 0 || self.max_total > MAX_CONNECTIONS {
            return Err(validation_error("connections_max_total_out_of_range"));
        }

        if self.max_per_download == 0 {
            return Err(validation_error("connections_max_per_download_zero"));
        }

        if self.max_per_download > self.max_total {
            return Err(validation_error(
                "connections_max_per_download_exceeds_total",
            ));
        }

        if self.max_per_origin == 0 {
            return Err(validation_error("connections_max_per_origin_zero"));
        }

        if self.max_per_origin > self.max_total {
            return Err(validation_error("connections_max_per_origin_exceeds_total"));
        }

        Ok(())
    }
}

/// Network timeout limits for one request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeoutPolicy {
    /// Time allowed to establish a connection.
    ///
    /// Defaults to 10 seconds. Must be greater than zero and at most one hour.
    pub connect: Duration,
    /// Time allowed from a completed connection until response headers arrive.
    ///
    /// Defaults to 30 seconds. Must be greater than zero and at most one hour.
    pub response_headers: Duration,
    /// Maximum time a response body may remain idle between reads.
    ///
    /// Defaults to 60 seconds. Must be greater than zero and at most one hour.
    pub read_idle: Duration,
}

impl Default for TimeoutPolicy {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            response_headers: Duration::from_secs(30),
            read_idle: Duration::from_secs(60),
        }
    }
}

impl TimeoutPolicy {
    /// Validates all timeout limits.
    pub fn validate(&self) -> Result<(), DownloadError> {
        if self.connect.is_zero() || self.connect > MAX_TIMEOUT {
            return Err(validation_error("timeouts_connect_out_of_range"));
        }

        if self.response_headers.is_zero() || self.response_headers > MAX_TIMEOUT {
            return Err(validation_error("timeouts_response_headers_out_of_range"));
        }

        if self.read_idle.is_zero() || self.read_idle > MAX_TIMEOUT {
            return Err(validation_error("timeouts_read_idle_out_of_range"));
        }

        Ok(())
    }
}

/// Bounds for adapting the byte size of downloaded pieces.
///
/// All sizes are in bytes, must be powers of two, and must satisfy
/// `min_bytes <= initial_bytes <= max_bytes`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PieceSizePolicy {
    /// Smallest piece size considered by the adaptive policy.
    ///
    /// Defaults to 64 KiB and must be in `16 KiB..=256 MiB`.
    pub min_bytes: u64,
    /// Piece size used when a transfer starts.
    ///
    /// Defaults to 1 MiB and must be in `min_bytes..=max_bytes`.
    pub initial_bytes: u64,
    /// Largest piece size considered by the adaptive policy.
    ///
    /// Defaults to 64 MiB and must be in `16 KiB..=256 MiB`.
    pub max_bytes: u64,
}

impl Default for PieceSizePolicy {
    fn default() -> Self {
        Self {
            min_bytes: 64 * 1024,
            initial_bytes: 1024 * 1024,
            max_bytes: 64 * 1024 * 1024,
        }
    }
}

impl PieceSizePolicy {
    /// Validates piece-size bounds, powers of two, and ordering.
    pub fn validate(&self) -> Result<(), DownloadError> {
        if !(MIN_PIECE_SIZE..=MAX_PIECE_SIZE).contains(&self.min_bytes) {
            return Err(validation_error("piece_size_min_out_of_range"));
        }

        if !(MIN_PIECE_SIZE..=MAX_PIECE_SIZE).contains(&self.initial_bytes) {
            return Err(validation_error("piece_size_initial_out_of_range"));
        }

        if !(MIN_PIECE_SIZE..=MAX_PIECE_SIZE).contains(&self.max_bytes) {
            return Err(validation_error("piece_size_max_out_of_range"));
        }

        if !self.min_bytes.is_power_of_two() {
            return Err(validation_error("piece_size_min_not_power_of_two"));
        }

        if !self.initial_bytes.is_power_of_two() {
            return Err(validation_error("piece_size_initial_not_power_of_two"));
        }

        if !self.max_bytes.is_power_of_two() {
            return Err(validation_error("piece_size_max_not_power_of_two"));
        }

        if self.initial_bytes < self.min_bytes {
            return Err(validation_error("piece_size_initial_below_min"));
        }

        if self.max_bytes < self.initial_bytes {
            return Err(validation_error("piece_size_max_below_initial"));
        }

        Ok(())
    }
}

/// Retry limits for a single request.
///
/// Delays grow exponentially after failed attempts and are capped at
/// `max_backoff`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetryPolicy {
    /// Maximum attempts for one request, including the initial attempt.
    ///
    /// Defaults to 4 and must be in `1..=20`.
    pub max_attempts: u32,
    /// Delay before the first retry.
    ///
    /// Defaults to 250 milliseconds and must be in `1 ms..=60 s`.
    pub initial_backoff: Duration,
    /// Upper bound for any retry delay.
    ///
    /// Defaults to 30 seconds and must be in `initial_backoff..=10 min`.
    pub max_backoff: Duration,
    /// Maximum random variation applied to retry delays, as a percentage.
    ///
    /// Defaults to 20. Zero disables jitter, and values above 100 are invalid.
    pub jitter_percent: u8,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 4,
            initial_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(30),
            jitter_percent: 20,
        }
    }
}

impl RetryPolicy {
    /// Validates attempt counts, backoff bounds, and jitter.
    pub fn validate(&self) -> Result<(), DownloadError> {
        if !(1..=MAX_RETRY_ATTEMPTS).contains(&self.max_attempts) {
            return Err(validation_error("retry_max_attempts_out_of_range"));
        }

        if self.initial_backoff < MIN_INITIAL_BACKOFF || self.initial_backoff > MAX_INITIAL_BACKOFF
        {
            return Err(validation_error("retry_initial_backoff_out_of_range"));
        }

        if self.max_backoff < MIN_INITIAL_BACKOFF || self.max_backoff > MAX_RETRY_BACKOFF {
            return Err(validation_error("retry_max_backoff_out_of_range"));
        }

        if self.max_backoff < self.initial_backoff {
            return Err(validation_error("retry_max_backoff_below_initial"));
        }

        if self.jitter_percent > 100 {
            return Err(validation_error("retry_jitter_percent_out_of_range"));
        }

        Ok(())
    }
}

/// Free-space headroom required before and during a download.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiskReservePolicy {
    /// Free bytes that must remain available after the download completes.
    ///
    /// Defaults to 256 MiB.
    pub min_free_bytes: u64,
    /// Additional headroom as a percentage of the expected content size.
    ///
    /// Defaults to 5 and must not exceed 50.
    pub reserve_percent: u8,
}

impl Default for DiskReservePolicy {
    fn default() -> Self {
        Self {
            min_free_bytes: 256 * 1024 * 1024,
            reserve_percent: 5,
        }
    }
}

impl DiskReservePolicy {
    /// Validates the reserve percentage.
    pub fn validate(&self) -> Result<(), DownloadError> {
        if self.reserve_percent > MAX_DISK_RESERVE_PERCENT {
            return Err(validation_error("disk_reserve_percent_out_of_range"));
        }

        Ok(())
    }
}

/// Controls when completed writes must be synchronized to durable storage.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DurabilityPolicy {
    /// Synchronize data and metadata before progress or completion is reported.
    #[default]
    Durable,
    /// Permit progress or completion to be reported before synchronized storage.
    ///
    /// This mode requires [`ResumeVerificationMode::Full`]. Combining it with
    /// [`ResumeVerificationMode::Fast`] is rejected by configuration validation.
    Relaxed,
}

/// Controls how much completed data is rechecked when resuming.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ResumeVerificationMode {
    /// Reuse completed ranges using journal data and the physical part-file
    /// length when a whole-file verifier is configured.
    ///
    /// File modification times are not used as an integrity signal. This mode
    /// is the default for [`DurabilityPolicy::Durable`] and is rejected with
    /// [`DurabilityPolicy::Relaxed`].
    #[default]
    Fast,
    /// Rehash completed data before reusing it.
    Full,
}

/// Complete validated configuration for the download engine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DownloadConfig {
    /// Concurrent connection limits.
    pub connection_limits: ConnectionLimits,
    /// Network timeout limits.
    pub timeouts: TimeoutPolicy,
    /// Adaptive piece-size bounds.
    pub piece_size: PieceSizePolicy,
    /// Retry and backoff policy.
    pub retry: RetryPolicy,
    /// Required free-space headroom.
    pub disk_reserve: DiskReservePolicy,
    /// Synchronization policy for acknowledged progress and completion.
    pub durability: DurabilityPolicy,
    /// Verification depth when resuming a partial download.
    pub resume_verification: ResumeVerificationMode,
}

impl Default for DownloadConfig {
    fn default() -> Self {
        Self {
            connection_limits: ConnectionLimits::default(),
            timeouts: TimeoutPolicy::default(),
            piece_size: PieceSizePolicy::default(),
            retry: RetryPolicy::default(),
            disk_reserve: DiskReservePolicy::default(),
            durability: DurabilityPolicy::Durable,
            resume_verification: ResumeVerificationMode::Fast,
        }
    }
}

impl DownloadConfig {
    /// Validates every configuration section and cross-field invariant.
    ///
    /// [`DurabilityPolicy::Relaxed`] requires
    /// [`ResumeVerificationMode::Full`] because relaxed journal checkpoints
    /// are not synchronized before they become reusable.
    ///
    /// # Errors
    ///
    /// Returns a [`DownloadErrorKind::Validation`] error with the first stable
    /// configuration reason code encountered. A relaxed configuration using
    /// fast resume returns `relaxed_durability_requires_full_resume`.
    pub fn validate(&self) -> Result<(), DownloadError> {
        self.connection_limits.validate()?;
        self.timeouts.validate()?;
        self.piece_size.validate()?;
        self.retry.validate()?;
        self.disk_reserve.validate()?;
        if self.durability == DurabilityPolicy::Relaxed
            && self.resume_verification == ResumeVerificationMode::Fast
        {
            return Err(validation_error("relaxed_durability_requires_full_resume"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_invalid(result: Result<(), DownloadError>, expected_code: &str) {
        let error = result.expect_err("configuration should be rejected");
        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), expected_code);
        assert_eq!(error.to_string(), format!("validation: {expected_code}"));
    }

    #[test]
    fn defaults_match_documented_values_and_validate() {
        let config = DownloadConfig::default();

        assert_eq!(config.connection_limits.max_total, 64);
        assert_eq!(config.connection_limits.max_per_download, 8);
        assert_eq!(config.connection_limits.max_per_origin, 16);

        assert_eq!(config.timeouts.connect, Duration::from_secs(10));
        assert_eq!(config.timeouts.response_headers, Duration::from_secs(30));
        assert_eq!(config.timeouts.read_idle, Duration::from_secs(60));

        assert_eq!(config.piece_size.min_bytes, 64 * 1024);
        assert_eq!(config.piece_size.initial_bytes, 1024 * 1024);
        assert_eq!(config.piece_size.max_bytes, 64 * 1024 * 1024);

        assert_eq!(config.retry.max_attempts, 4);
        assert_eq!(config.retry.initial_backoff, Duration::from_millis(250));
        assert_eq!(config.retry.max_backoff, Duration::from_secs(30));
        assert_eq!(config.retry.jitter_percent, 20);

        assert_eq!(config.disk_reserve.min_free_bytes, 256 * 1024 * 1024);
        assert_eq!(config.disk_reserve.reserve_percent, 5);
        assert_eq!(config.durability, DurabilityPolicy::Durable);
        assert_eq!(config.resume_verification, ResumeVerificationMode::Fast);

        assert_eq!(config.validate(), Ok(()));
    }

    #[test]
    fn connection_limits_enforce_bounds_and_relationships() {
        let limits = ConnectionLimits {
            max_total: 0,
            ..Default::default()
        };
        assert_invalid(limits.validate(), "connections_max_total_out_of_range");

        let limits = ConnectionLimits {
            max_total: MAX_CONNECTIONS + 1,
            ..Default::default()
        };
        assert_invalid(limits.validate(), "connections_max_total_out_of_range");

        let limits = ConnectionLimits {
            max_per_download: 0,
            ..Default::default()
        };
        assert_invalid(limits.validate(), "connections_max_per_download_zero");

        let limits = ConnectionLimits {
            max_per_download: 65,
            ..Default::default()
        };
        assert_invalid(
            limits.validate(),
            "connections_max_per_download_exceeds_total",
        );

        let limits = ConnectionLimits {
            max_per_origin: 0,
            ..Default::default()
        };
        assert_invalid(limits.validate(), "connections_max_per_origin_zero");

        let limits = ConnectionLimits {
            max_per_origin: 65,
            ..Default::default()
        };
        assert_invalid(
            limits.validate(),
            "connections_max_per_origin_exceeds_total",
        );

        let limits = ConnectionLimits {
            max_total: MAX_CONNECTIONS,
            max_per_download: MAX_CONNECTIONS,
            max_per_origin: MAX_CONNECTIONS,
        };
        assert_eq!(limits.validate(), Ok(()));
    }

    #[test]
    fn timeout_policy_rejects_zero_and_excessive_values() {
        let timeouts = TimeoutPolicy {
            connect: Duration::ZERO,
            ..Default::default()
        };
        assert_invalid(timeouts.validate(), "timeouts_connect_out_of_range");

        let timeouts = TimeoutPolicy {
            connect: MAX_TIMEOUT + Duration::from_nanos(1),
            ..Default::default()
        };
        assert_invalid(timeouts.validate(), "timeouts_connect_out_of_range");

        let timeouts = TimeoutPolicy {
            response_headers: Duration::ZERO,
            ..Default::default()
        };
        assert_invalid(
            timeouts.validate(),
            "timeouts_response_headers_out_of_range",
        );

        let timeouts = TimeoutPolicy {
            response_headers: MAX_TIMEOUT + Duration::from_nanos(1),
            ..Default::default()
        };
        assert_invalid(
            timeouts.validate(),
            "timeouts_response_headers_out_of_range",
        );

        let timeouts = TimeoutPolicy {
            read_idle: Duration::ZERO,
            ..Default::default()
        };
        assert_invalid(timeouts.validate(), "timeouts_read_idle_out_of_range");

        let timeouts = TimeoutPolicy {
            read_idle: MAX_TIMEOUT + Duration::from_nanos(1),
            ..Default::default()
        };
        assert_invalid(timeouts.validate(), "timeouts_read_idle_out_of_range");
    }

    #[test]
    fn piece_size_policy_enforces_ranges_powers_and_ordering() {
        let piece = PieceSizePolicy {
            min_bytes: MIN_PIECE_SIZE / 2,
            ..Default::default()
        };
        assert_invalid(piece.validate(), "piece_size_min_out_of_range");

        let piece = PieceSizePolicy {
            initial_bytes: 48 * 1024,
            ..Default::default()
        };
        assert_invalid(piece.validate(), "piece_size_initial_not_power_of_two");

        let piece = PieceSizePolicy {
            max_bytes: MAX_PIECE_SIZE * 2,
            ..Default::default()
        };
        assert_invalid(piece.validate(), "piece_size_max_out_of_range");

        let piece = PieceSizePolicy {
            initial_bytes: 32 * 1024,
            ..Default::default()
        };
        assert_invalid(piece.validate(), "piece_size_initial_below_min");

        let piece = PieceSizePolicy {
            max_bytes: 512 * 1024,
            ..Default::default()
        };
        assert_invalid(piece.validate(), "piece_size_max_below_initial");

        let piece = PieceSizePolicy {
            min_bytes: MIN_PIECE_SIZE,
            initial_bytes: MIN_PIECE_SIZE,
            max_bytes: MIN_PIECE_SIZE,
        };
        assert_eq!(piece.validate(), Ok(()));
    }

    #[test]
    fn retry_policy_enforces_bounds_and_backoff_order() {
        let retry = RetryPolicy {
            max_attempts: 0,
            ..Default::default()
        };
        assert_invalid(retry.validate(), "retry_max_attempts_out_of_range");

        let retry = RetryPolicy {
            max_attempts: MAX_RETRY_ATTEMPTS + 1,
            ..Default::default()
        };
        assert_invalid(retry.validate(), "retry_max_attempts_out_of_range");

        let retry = RetryPolicy {
            initial_backoff: Duration::ZERO,
            ..Default::default()
        };
        assert_invalid(retry.validate(), "retry_initial_backoff_out_of_range");

        let retry = RetryPolicy {
            initial_backoff: MAX_INITIAL_BACKOFF + Duration::from_millis(1),
            ..Default::default()
        };
        assert_invalid(retry.validate(), "retry_initial_backoff_out_of_range");

        let retry = RetryPolicy {
            max_backoff: MAX_RETRY_BACKOFF + Duration::from_millis(1),
            ..Default::default()
        };
        assert_invalid(retry.validate(), "retry_max_backoff_out_of_range");

        let retry = RetryPolicy {
            max_backoff: Duration::from_millis(100),
            ..Default::default()
        };
        assert_invalid(retry.validate(), "retry_max_backoff_below_initial");

        let retry = RetryPolicy {
            max_backoff: Duration::from_secs(1),
            jitter_percent: 101,
            ..Default::default()
        };
        assert_invalid(retry.validate(), "retry_jitter_percent_out_of_range");

        let retry = RetryPolicy {
            max_backoff: Duration::from_secs(1),
            jitter_percent: 100,
            ..Default::default()
        };
        assert_eq!(retry.validate(), Ok(()));

        let retry = RetryPolicy {
            max_attempts: 1,
            initial_backoff: MIN_INITIAL_BACKOFF,
            max_backoff: MAX_RETRY_BACKOFF,
            jitter_percent: 0,
        };
        assert_eq!(retry.validate(), Ok(()));
    }

    #[test]
    fn disk_reserve_policy_bounds_percentage() {
        let reserve = DiskReservePolicy {
            reserve_percent: MAX_DISK_RESERVE_PERCENT + 1,
            ..Default::default()
        };
        assert_invalid(reserve.validate(), "disk_reserve_percent_out_of_range");

        let reserve = DiskReservePolicy {
            min_free_bytes: u64::MAX,
            reserve_percent: MAX_DISK_RESERVE_PERCENT,
        };
        assert_eq!(reserve.validate(), Ok(()));
    }

    #[test]
    fn relaxed_durability_requires_full_resume_verification() {
        let invalid = DownloadConfig {
            durability: DurabilityPolicy::Relaxed,
            ..Default::default()
        };
        assert_invalid(
            invalid.validate(),
            "relaxed_durability_requires_full_resume",
        );

        let valid = DownloadConfig {
            durability: DurabilityPolicy::Relaxed,
            resume_verification: ResumeVerificationMode::Full,
            ..Default::default()
        };
        assert_eq!(valid.validate(), Ok(()));
    }

    #[test]
    fn top_level_validation_propagates_section_errors() {
        let config = DownloadConfig {
            timeouts: TimeoutPolicy {
                read_idle: Duration::ZERO,
                ..Default::default()
            },
            ..Default::default()
        };

        assert_invalid(config.validate(), "timeouts_read_idle_out_of_range");
    }
}
