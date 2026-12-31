//! Deterministic byte-range planning.
//!
//! This module converts a resource length into contiguous, balanced byte
//! segments. Plans contain no transport state and perform no I/O.

use std::fmt;

/// A validated half-open byte range `[offset, offset + length)`.
///
/// Construction rejects ranges whose end offset would exceed `u64::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteSegment {
    offset: u64,
    length: u64,
}

impl ByteSegment {
    /// Creates a segment covering `[offset, offset + length)`.
    ///
    /// A zero-length segment is valid when `offset` is representable.
    ///
    /// # Errors
    ///
    /// Returns [`PlanError::LengthOverflow`] when `offset + length` does not
    /// fit in a `u64`.
    pub const fn new(offset: u64, length: u64) -> Result<Self, PlanError> {
        match offset.checked_add(length) {
            Some(_) => Ok(Self { offset, length }),
            None => Err(PlanError::LengthOverflow),
        }
    }

    /// Returns the first byte offset in the segment.
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// Returns the number of bytes in the segment.
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// Returns the exclusive end offset.
    ///
    /// The value always fits in a `u64` because construction validates the
    /// range.
    pub const fn end(&self) -> u64 {
        self.offset + self.length
    }

    /// Returns `true` when the segment contains no bytes.
    #[cfg(test)]
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }
}

/// Configuration for [`plan_segments`].
///
/// A valid configuration satisfies all of the following:
///
/// - `min_segment_size > 0`;
/// - `min_segment_size <= target_segment_size <= max_segment_size`;
/// - `max_segments > 0`.
///
/// [`Default`] uses an 8 MiB target, a 1 MiB minimum, a 32 MiB maximum, and a
/// cap of 16,384 segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentPlanConfig {
    /// Preferred upper size for generated segments, in bytes.
    pub target_segment_size: u64,
    /// Minimum size for a segment when a resource is split, in bytes.
    ///
    /// A resource smaller than this value may still use one segment.
    pub min_segment_size: u64,
    /// Hard upper limit for any generated segment, in bytes.
    pub max_segment_size: u64,
    /// Maximum number of segments a plan may contain.
    pub max_segments: usize,
}

impl SegmentPlanConfig {
    /// Checks that the configuration invariants hold.
    ///
    /// # Errors
    ///
    /// Returns a stable [`PlanError`] variant describing the first violated
    /// invariant.
    pub const fn validate(&self) -> Result<(), PlanError> {
        if self.min_segment_size == 0 {
            return Err(PlanError::ZeroMinSegmentSize);
        }
        if self.target_segment_size < self.min_segment_size {
            return Err(PlanError::TargetBelowMinSegmentSize);
        }
        if self.target_segment_size > self.max_segment_size {
            return Err(PlanError::TargetAboveMaxSegmentSize);
        }
        if self.max_segments == 0 {
            return Err(PlanError::ZeroSegmentLimit);
        }
        Ok(())
    }
}

impl Default for SegmentPlanConfig {
    fn default() -> Self {
        Self {
            target_segment_size: 8 * 1024 * 1024,
            min_segment_size: 1024 * 1024,
            max_segment_size: 32 * 1024 * 1024,
            max_segments: 16_384,
        }
    }
}

/// Errors returned by segment validation and planning.
///
/// Error messages are fixed strings and never include rejected input values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlanError {
    /// `min_segment_size` was zero.
    ZeroMinSegmentSize,
    /// `target_segment_size` was smaller than `min_segment_size`.
    TargetBelowMinSegmentSize,
    /// `target_segment_size` was larger than `max_segment_size`.
    TargetAboveMaxSegmentSize,
    /// `max_segments` was zero.
    ZeroSegmentLimit,
    /// `max_segments` is too small to keep every segment within `max_segment_size`.
    SegmentLimitExceeded,
    /// No segment count satisfies both `min_segment_size` and `max_segment_size`.
    InfeasibleSegmentSizes,
    /// A segment end offset would exceed `u64::MAX`.
    LengthOverflow,
    /// The planner could not allocate storage for the requested segment count.
    AllocationFailed,
}

impl fmt::Display for PlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::ZeroMinSegmentSize => "minimum segment size must be greater than zero",
            Self::TargetBelowMinSegmentSize => {
                "target segment size must not be smaller than the minimum"
            }
            Self::TargetAboveMaxSegmentSize => {
                "target segment size must not be larger than the maximum"
            }
            Self::ZeroSegmentLimit => "segment limit must be greater than zero",
            Self::SegmentLimitExceeded => {
                "segment limit is too small for the configured maximum segment size"
            }
            Self::InfeasibleSegmentSizes => {
                "no segment count satisfies the configured minimum and maximum sizes"
            }
            Self::LengthOverflow => "byte segment end offset exceeds u64::MAX",
            Self::AllocationFailed => "failed to allocate storage for the segment plan",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for PlanError {}

/// A validated partition of a byte resource into contiguous segments.
///
/// For a plan with total length `L`, the segments cover `[0, L)` exactly in
/// ascending order. Segments do not overlap or leave gaps. A zero-length
/// resource has no segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentPlan {
    total_len: u64,
    segments: Vec<ByteSegment>,
}

impl SegmentPlan {
    /// Returns the total resource length in bytes.
    pub const fn total_len(&self) -> u64 {
        self.total_len
    }

    /// Returns the ordered segments in the plan.
    pub fn segments(&self) -> &[ByteSegment] {
        &self.segments
    }

    /// Returns the number of segments in the plan.
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Returns `true` when the plan contains no segments.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }
}

/// Splits `total_len` bytes into a deterministic, balanced segment plan.
///
/// # Algorithm
///
/// 1. Validate `config`.
/// 2. Return an empty plan when `total_len` is zero.
/// 3. Compute the preferred segment count as `ceil(total_len / target)`.
///    Cap it by `max_segments` and by `floor(total_len / min)` so split
///    segments stay at or above the minimum. A resource smaller than the
///    minimum may still use one segment.
/// 4. Require the selected count to be at least `ceil(total_len / max)`.
///    Return [`PlanError::SegmentLimitExceeded`] when the segment cap is too
///    small, or [`PlanError::InfeasibleSegmentSizes`] when the size bounds
///    cannot be satisfied.
/// 5. Divide `total_len` by the selected count. If the quotient is `base` and
///    the remainder is `remainder`, the first `remainder` segments have
///    length `base + 1` and all remaining segments have length `base`.
///
/// Spreading the remainder across the plan avoids a short final tail. All
/// generated segments differ in length by at most one byte.
///
/// # Errors
///
/// Returns a [`PlanError`] when the configuration is invalid, the segment
/// limit is too small, no segment count satisfies the size bounds, a checked
/// arithmetic step overflows, or plan storage cannot be allocated.
///
/// # Invariants
///
/// For a non-empty resource, the returned plan:
///
/// - contains at least one and at most `config.max_segments` segments;
/// - starts at offset zero;
/// - is contiguous and non-overlapping;
/// - ends exactly at `total_len`;
/// - contains no empty segments;
/// - keeps every split segment within
///   `[min_segment_size, max_segment_size]`;
/// - uses segment lengths that differ by at most one byte;
/// - is identical across repeated calls with the same inputs.
pub fn plan_segments(total_len: u64, config: &SegmentPlanConfig) -> Result<SegmentPlan, PlanError> {
    config.validate()?;

    if total_len == 0 {
        return Ok(SegmentPlan {
            total_len,
            segments: Vec::new(),
        });
    }

    let max_segments = u64::try_from(config.max_segments).unwrap_or(u64::MAX);
    let required_count = total_len.div_ceil(config.max_segment_size);

    if required_count > max_segments {
        return Err(PlanError::SegmentLimitExceeded);
    }

    let preferred_count = total_len.div_ceil(config.target_segment_size);
    let count_by_minimum = if total_len < config.min_segment_size {
        1
    } else {
        total_len / config.min_segment_size
    };
    let count = preferred_count
        .min(max_segments)
        .min(count_by_minimum)
        .max(1);

    if count < required_count {
        return Err(PlanError::InfeasibleSegmentSizes);
    }

    let count_usize = usize::try_from(count).map_err(|_| PlanError::AllocationFailed)?;
    let mut segments = Vec::new();
    segments
        .try_reserve_exact(count_usize)
        .map_err(|_| PlanError::AllocationFailed)?;

    let base_length = total_len / count;
    let remainder = total_len % count;
    let mut offset = 0_u64;

    for index in 0..count {
        let extra = u64::from(index < remainder);
        let length = base_length
            .checked_add(extra)
            .ok_or(PlanError::LengthOverflow)?;
        let segment = ByteSegment::new(offset, length)?;
        offset = segment.end();
        segments.push(segment);
    }

    debug_assert_eq!(offset, total_len);

    Ok(SegmentPlan {
        total_len,
        segments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(
        min_segment_size: u64,
        target_segment_size: u64,
        max_segment_size: u64,
        max_segments: usize,
    ) -> SegmentPlanConfig {
        SegmentPlanConfig {
            target_segment_size,
            min_segment_size,
            max_segment_size,
            max_segments,
        }
    }

    fn assert_valid_plan(total_len: u64, config: &SegmentPlanConfig, plan: &SegmentPlan) {
        assert_eq!(plan.total_len(), total_len);
        assert_eq!(plan.segment_count(), plan.segments().len());

        if total_len == 0 {
            assert!(plan.is_empty());
            assert!(plan.segments().is_empty());
            return;
        }

        let segments = plan.segments();
        assert!(!plan.is_empty());
        assert!(!segments.is_empty());
        assert!(segments.len() <= config.max_segments);

        let mut expected_offset = 0_u64;
        for segment in segments {
            assert_eq!(segment.offset(), expected_offset);
            assert!(!segment.is_empty());
            assert!(segment.length() <= config.max_segment_size);
            if segments.len() > 1 || total_len >= config.min_segment_size {
                assert!(segment.length() >= config.min_segment_size);
            }
            expected_offset = segment.end();
        }

        assert_eq!(expected_offset, total_len);

        let covered = segments
            .iter()
            .map(|segment| u128::from(segment.length()))
            .sum::<u128>();
        assert_eq!(covered, u128::from(total_len));

        if let (Some(min_length), Some(max_length)) = (
            segments.iter().map(ByteSegment::length).min(),
            segments.iter().map(ByteSegment::length).max(),
        ) {
            assert!(max_length - min_length <= 1);
        }
    }

    #[test]
    fn zero_length_resource_returns_empty_plan() {
        let config = SegmentPlanConfig::default();
        let plan = plan_segments(0, &config).expect("empty resource should plan");

        assert_eq!(plan.total_len(), 0);
        assert_eq!(plan.segment_count(), 0);
        assert!(plan.is_empty());
        assert!(plan.segments().is_empty());
    }

    #[test]
    fn invalid_configs_are_rejected() {
        assert_eq!(
            config(0, 8, 16, 4).validate(),
            Err(PlanError::ZeroMinSegmentSize)
        );
        assert_eq!(
            config(8, 7, 16, 4).validate(),
            Err(PlanError::TargetBelowMinSegmentSize)
        );
        assert_eq!(
            config(1, 17, 16, 4).validate(),
            Err(PlanError::TargetAboveMaxSegmentSize)
        );
        assert_eq!(
            config(1, 8, 16, 0).validate(),
            Err(PlanError::ZeroSegmentLimit)
        );

        let invalid = config(0, 8, 16, 4);
        assert_eq!(
            plan_segments(0, &invalid),
            Err(PlanError::ZeroMinSegmentSize)
        );
    }

    #[test]
    fn small_resource_uses_one_segment_below_minimum() {
        let config = config(100, 200, 500, 10);
        let plan = plan_segments(50, &config).expect("small resource should plan");

        assert_eq!(plan.segment_count(), 1);
        assert_eq!(plan.segments()[0].offset(), 0);
        assert_eq!(plan.segments()[0].length(), 50);
        assert_valid_plan(50, &config, &plan);
    }

    #[test]
    fn small_resource_avoids_split_below_minimum() {
        let config = config(6, 8, 10, 10);
        let plan = plan_segments(9, &config).expect("single segment should fit");

        assert_eq!(plan.segment_count(), 1);
        assert_eq!(plan.segments()[0].offset(), 0);
        assert_eq!(plan.segments()[0].length(), 9);
        assert_valid_plan(9, &config, &plan);
    }

    #[test]
    fn exact_multiple_produces_equal_segments() {
        let config = config(1, 8, 10, 100);
        let plan = plan_segments(24, &config).expect("exact multiple should plan");

        let expected = [
            ByteSegment::new(0, 8).expect("valid segment"),
            ByteSegment::new(8, 8).expect("valid segment"),
            ByteSegment::new(16, 8).expect("valid segment"),
        ];

        assert_eq!(plan.segments(), expected);
        assert_valid_plan(24, &config, &plan);
    }

    #[test]
    fn remainder_is_balanced_without_a_short_tail() {
        let config = config(1, 8, 10, 100);
        let plan = plan_segments(25, &config).expect("remainder should plan");
        let lengths = plan
            .segments()
            .iter()
            .map(ByteSegment::length)
            .collect::<Vec<_>>();

        assert_eq!(lengths, vec![7, 6, 6, 6]);
        assert_valid_plan(25, &config, &plan);
    }

    #[test]
    fn remainder_below_target_respects_minimum() {
        let config = config(2, 10, 20, 100);
        let plan = plan_segments(11, &config).expect("remainder should plan");
        let lengths = plan
            .segments()
            .iter()
            .map(ByteSegment::length)
            .collect::<Vec<_>>();

        assert_eq!(lengths, vec![6, 5]);
        assert_valid_plan(11, &config, &plan);
    }

    #[test]
    fn segment_limit_caps_count_when_size_bounds_allow() {
        let config = config(4, 8, 32, 2);
        let plan = plan_segments(64, &config).expect("capped plan should fit");
        let lengths = plan
            .segments()
            .iter()
            .map(ByteSegment::length)
            .collect::<Vec<_>>();

        assert_eq!(lengths, vec![32, 32]);
        assert_valid_plan(64, &config, &plan);
    }

    #[test]
    fn segment_limit_rejects_required_count_above_cap() {
        let config = config(1, 8, 16, 2);

        assert_eq!(
            plan_segments(33, &config),
            Err(PlanError::SegmentLimitExceeded)
        );
    }

    #[test]
    fn infeasible_size_bounds_are_reported() {
        let config = config(6, 8, 10, 10);

        assert_eq!(
            plan_segments(11, &config),
            Err(PlanError::InfeasibleSegmentSizes)
        );
    }

    #[test]
    fn byte_segment_checks_range_overflow() {
        let empty_tail = ByteSegment::new(u64::MAX, 0).expect("zero length is representable");
        assert!(empty_tail.is_empty());
        assert_eq!(empty_tail.offset(), u64::MAX);
        assert_eq!(empty_tail.end(), u64::MAX);

        let final_byte = ByteSegment::new(u64::MAX - 1, 1).expect("final byte is representable");
        assert_eq!(final_byte.end(), u64::MAX);

        assert_eq!(
            ByteSegment::new(u64::MAX, 1),
            Err(PlanError::LengthOverflow)
        );
        assert_eq!(
            ByteSegment::new(u64::MAX / 2 + 1, u64::MAX / 2 + 1),
            Err(PlanError::LengthOverflow)
        );
    }

    #[test]
    fn large_u64_values_are_partitioned_without_overflow() {
        let config = config(1, u64::MAX / 2, u64::MAX, 4);
        let plan = plan_segments(u64::MAX, &config).expect("large resource should plan");

        assert_eq!(plan.segment_count(), 3);
        assert_eq!(plan.segments()[0].offset(), 0);
        assert_eq!(
            plan.segments().last().expect("plan has segments").end(),
            u64::MAX
        );
        assert_valid_plan(u64::MAX, &config, &plan);
    }

    #[test]
    fn plans_are_deterministic_contiguous_and_non_overlapping() {
        let config = config(4, 8, 16, 256);
        let totals = [
            0_u64, 1, 2, 7, 8, 9, 15, 16, 17, 25, 31, 32, 33, 63, 64, 65, 1000, 1001,
        ];

        for total_len in totals {
            let first = plan_segments(total_len, &config).expect("plan should be feasible");
            let second = plan_segments(total_len, &config).expect("plan should be repeatable");

            assert_eq!(first, second);
            assert_valid_plan(total_len, &config, &first);

            for pair in first.segments().windows(2) {
                assert_eq!(pair[0].end(), pair[1].offset());
                assert!(pair[0].end() <= pair[1].offset());
            }
        }
    }
}
