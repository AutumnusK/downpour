//! Versioned resume journal payload encoding and decoding.
//!
//! This module defines the payload carried inside one opaque journal frame. It
//! validates and serializes individual records only; journal framing,
//! checksums, sequence numbers, and file I/O remain the responsibility of the
//! surrounding journal and file engine.
//!
//! # Payload format
//!
//! Every payload begins with a one-byte format version and a one-byte record
//! kind. All integer fields use little-endian byte order. No payload may
//! contain trailing bytes.
//!
//! ## Resume header
//!
//! A header has record kind `1` and the following layout:
//!
//! | Offset | Size | Field |
//! | ---: | ---: | --- |
//! | 0 | 1 | Format version, currently `1` |
//! | 1 | 1 | Record kind: `1` (header) |
//! | 2 | 1 | Flags: bit 0 = source identity, bit 1 = expected file digest, bits 2..7 = zero |
//! | 3 | 8 | Total resource length in bytes (`u64`) |
//! | 11 | 0 or 32 | Optional source-identity digest when bit 0 is set |
//! | 11 or 43 | 0 or 32 | Optional expected whole-file BLAKE3 digest when bit 1 is set |
//! | variable | 32 | Segment-plan identity digest |
//!
//! Optional digest blocks are omitted entirely when their flag is clear. A
//! header is between 43 and 107 bytes long.
//!
//! ## Completed segment checkpoint
//!
//! A checkpoint has record kind `2` and a fixed 58-byte layout:
//!
//! | Offset | Size | Field |
//! | ---: | ---: | --- |
//! | 0 | 1 | Format version, currently `1` |
//! | 1 | 1 | Record kind: `2` (completed segment checkpoint) |
//! | 2 | 8 | Zero-based segment index (`u64`) |
//! | 10 | 8 | Segment offset in bytes (`u64`) |
//! | 18 | 8 | Segment length in bytes (`u64`) |
//! | 26 | 32 | BLAKE3-256 digest of the completed segment bytes |
//!
//! The maximum encoded payload is [`RESUME_MAX_ENCODED_BYTES`], or 107 bytes.
//! This is far below the journal payload hard limit. Records never store raw
//! URLs, headers, entity tags, paths, or secrets. Source identity, when
//! present, is an opaque caller-supplied digest of a strong validator or other
//! stable source identity.
//!
//! # Cross-record invariants
//!
//! Decoding validates one record at a time. Before trusting a recovered
//! checkpoint stream, the future file engine must enforce all of the
//! following invariants:
//!
//! - The stream begins with exactly one header before any segment checkpoint.
//! - The header total length matches the planned resource length and the
//!   partial file length. The sum of all segments in the segment plan must
//!   equal that total length.
//! - The header's source identity and expected file digest, when present,
//!   match the verified values for the current source and resource. An absent
//!   source identity must not be treated as proof that bytes came from the
//!   current source.
//! - The header's segment-plan digest matches the deterministic segment plan
//!   used for the current download.
//! - Segment checkpoints may be appended in completion order, not segment-index
//!   order. Every checkpoint index must be within the plan, occur at most once,
//!   and map to the same planned offset and length.
//! - Segment ranges must match the plan's index order, be disjoint, and lie
//!   within the header total length. Completed ranges must cover a subset of
//!   the plan; final completion requires full coverage of `0..total_len` with no
//!   gaps or overlaps.
//! - Each checkpoint digest is verified against the bytes at rest before the
//!   segment is reused. Checkpoints are appended only after the corresponding
//!   partial-file data has been synchronized according to the durability
//!   policy.
//!
//! # Errors
//!
//! Encode and decode failures return sanitized [`DownloadError`] values with
//! [`DownloadErrorKind::Validation`] and stable reason codes. Rejected input
//! bytes and decoded field values are never included in error text or
//! [`Debug`](std::fmt::Debug) output. Record `Debug` implementations expose only
//! typed fields and non-secret digests.

use crate::error::{DownloadError, DownloadErrorKind};
use crate::verify::Blake3Digest;

/// Binary resume payload format version written and accepted by this module.
pub const RESUME_FORMAT_VERSION: u8 = 1;
/// Record kind byte for a [`ResumeHeader`].
pub const RESUME_KIND_HEADER: u8 = 1;
/// Record kind byte for a [`SegmentCheckpoint`].
pub const RESUME_KIND_SEGMENT: u8 = 2;
/// Largest valid encoded resume record, in bytes.
pub const RESUME_MAX_ENCODED_BYTES: usize = 107;

const HEADER_FLAG_SOURCE_IDENTITY: u8 = 1 << 0;
const HEADER_FLAG_EXPECTED_FILE_DIGEST: u8 = 1 << 1;
const HEADER_KNOWN_FLAGS: u8 = HEADER_FLAG_SOURCE_IDENTITY | HEADER_FLAG_EXPECTED_FILE_DIGEST;
const HEADER_FIXED_LEN: usize = 1 + 1 + 1 + 8;
const SEGMENT_LEN: usize = 1 + 1 + 8 + 8 + 8 + Blake3Digest::LENGTH;
const HEADER_MIN_LEN: usize = HEADER_FIXED_LEN + Blake3Digest::LENGTH;
const HEADER_MAX_LEN: usize = HEADER_MIN_LEN + (2 * Blake3Digest::LENGTH);

const _: () = assert!(HEADER_MAX_LEN == RESUME_MAX_ENCODED_BYTES);
const _: () = assert!(SEGMENT_LEN <= RESUME_MAX_ENCODED_BYTES);

/// Resume metadata stored in the first journal record for a download.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResumeHeader {
    /// Total length of the complete resource in bytes.
    pub total_len: u64,
    /// Optional caller-supplied digest of the strong validator or source identity.
    pub source_identity: Option<Blake3Digest>,
    /// Optional expected BLAKE3-256 digest of the complete resource.
    pub expected_file_digest: Option<Blake3Digest>,
    /// Caller-supplied identity digest of the deterministic segment plan.
    pub segment_plan_digest: Blake3Digest,
}

/// Checkpoint for one fully written and hashed segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SegmentCheckpoint {
    /// Zero-based index of the completed segment in the download plan.
    pub segment_index: u64,
    /// Byte offset of the segment from the beginning of the resource.
    pub offset: u64,
    /// Segment length in bytes. This value must be non-zero.
    pub length: u64,
    /// BLAKE3-256 digest of the completed segment bytes.
    pub digest: Blake3Digest,
}

/// One decoded or encodable resume journal payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResumeRecord {
    /// Initial metadata for a resume stream.
    Header(ResumeHeader),
    /// Checkpoint for a fully written and hashed segment.
    Segment(SegmentCheckpoint),
}

impl ResumeRecord {
    /// Encodes this record into its strict version 1 payload representation.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadErrorKind::Validation`] with reason code
    /// `resume_zero_segment_length` when a segment checkpoint has zero length,
    /// or `resume_segment_range_overflow` when its offset plus length would
    /// overflow a `u64`.
    pub fn encode(&self) -> Result<Vec<u8>, DownloadError> {
        let mut output = Vec::with_capacity(RESUME_MAX_ENCODED_BYTES);
        output.push(RESUME_FORMAT_VERSION);

        match self {
            Self::Header(header) => {
                output.push(RESUME_KIND_HEADER);
                let mut flags = 0_u8;
                if header.source_identity.is_some() {
                    flags |= HEADER_FLAG_SOURCE_IDENTITY;
                }
                if header.expected_file_digest.is_some() {
                    flags |= HEADER_FLAG_EXPECTED_FILE_DIGEST;
                }
                output.push(flags);
                output.extend_from_slice(&header.total_len.to_le_bytes());
                if let Some(source_identity) = header.source_identity {
                    output.extend_from_slice(source_identity.as_bytes());
                }
                if let Some(expected_file_digest) = header.expected_file_digest {
                    output.extend_from_slice(expected_file_digest.as_bytes());
                }
                output.extend_from_slice(header.segment_plan_digest.as_bytes());
            }
            Self::Segment(segment) => {
                validate_segment(segment)?;
                output.push(RESUME_KIND_SEGMENT);
                output.extend_from_slice(&segment.segment_index.to_le_bytes());
                output.extend_from_slice(&segment.offset.to_le_bytes());
                output.extend_from_slice(&segment.length.to_le_bytes());
                output.extend_from_slice(segment.digest.as_bytes());
            }
        }

        debug_assert!(output.len() <= RESUME_MAX_ENCODED_BYTES);
        Ok(output)
    }

    /// Decodes one complete version 1 resume payload.
    ///
    /// The input must contain exactly one record and no trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadErrorKind::Validation`] with one of these stable
    /// reason codes:
    ///
    /// - `resume_payload_too_large`: input exceeds [`RESUME_MAX_ENCODED_BYTES`].
    /// - `resume_truncated`: input ends before the selected record is complete.
    /// - `resume_unsupported_version`: the version byte is not supported.
    /// - `resume_unknown_kind`: the record kind byte is not recognized.
    /// - `resume_invalid_flags`: reserved header flag bits are set.
    /// - `resume_trailing_bytes`: bytes remain after a complete record.
    /// - `resume_zero_segment_length`: a checkpoint has zero length.
    /// - `resume_segment_range_overflow`: offset plus length overflows `u64`.
    pub fn decode(input: &[u8]) -> Result<Self, DownloadError> {
        if input.len() > RESUME_MAX_ENCODED_BYTES {
            return Err(payload_too_large_error());
        }

        let mut decoder = Decoder::new(input);
        let version = decoder.read_u8()?;
        if version != RESUME_FORMAT_VERSION {
            return Err(unsupported_version_error());
        }

        let kind = decoder.read_u8()?;
        let record = match kind {
            RESUME_KIND_HEADER => ResumeRecord::Header(decode_header(&mut decoder)?),
            RESUME_KIND_SEGMENT => ResumeRecord::Segment(decode_segment(&mut decoder)?),
            _ => return Err(unknown_kind_error()),
        };

        if decoder.remaining() != 0 {
            return Err(trailing_bytes_error());
        }
        Ok(record)
    }
}

struct Decoder<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Decoder<'a> {
    const fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.offset)
    }

    fn read_u8(&mut self) -> Result<u8, DownloadError> {
        let value = *self.input.get(self.offset).ok_or_else(truncated_error)?;
        self.offset = self.offset.checked_add(1).ok_or_else(truncated_error)?;
        Ok(value)
    }

    fn read_u64(&mut self) -> Result<u64, DownloadError> {
        Ok(u64::from_le_bytes(self.read_array()?))
    }

    fn read_digest(&mut self) -> Result<Blake3Digest, DownloadError> {
        Ok(Blake3Digest::from_bytes(self.read_array()?))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], DownloadError> {
        let end = self.offset.checked_add(N).ok_or_else(truncated_error)?;
        let bytes = self
            .input
            .get(self.offset..end)
            .ok_or_else(truncated_error)?;
        let mut output = [0_u8; N];
        output.copy_from_slice(bytes);
        self.offset = end;
        Ok(output)
    }
}

fn decode_header(decoder: &mut Decoder<'_>) -> Result<ResumeHeader, DownloadError> {
    let flags = decoder.read_u8()?;
    if flags & !HEADER_KNOWN_FLAGS != 0 {
        return Err(invalid_flags_error());
    }

    let total_len = decoder.read_u64()?;
    let source_identity = if flags & HEADER_FLAG_SOURCE_IDENTITY != 0 {
        Some(decoder.read_digest()?)
    } else {
        None
    };
    let expected_file_digest = if flags & HEADER_FLAG_EXPECTED_FILE_DIGEST != 0 {
        Some(decoder.read_digest()?)
    } else {
        None
    };
    let segment_plan_digest = decoder.read_digest()?;

    Ok(ResumeHeader {
        total_len,
        source_identity,
        expected_file_digest,
        segment_plan_digest,
    })
}

fn decode_segment(decoder: &mut Decoder<'_>) -> Result<SegmentCheckpoint, DownloadError> {
    let segment_index = decoder.read_u64()?;
    let offset = decoder.read_u64()?;
    let length = decoder.read_u64()?;
    let digest = decoder.read_digest()?;

    let checkpoint = SegmentCheckpoint {
        segment_index,
        offset,
        length,
        digest,
    };
    validate_segment(&checkpoint)?;
    Ok(checkpoint)
}

fn validate_segment(segment: &SegmentCheckpoint) -> Result<(), DownloadError> {
    if segment.length == 0 {
        return Err(zero_segment_length_error());
    }
    if segment.offset.checked_add(segment.length).is_none() {
        return Err(segment_range_overflow_error());
    }
    Ok(())
}

const fn validation_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, reason_code)
}

const fn payload_too_large_error() -> DownloadError {
    validation_error("resume_payload_too_large")
}

const fn unsupported_version_error() -> DownloadError {
    validation_error("resume_unsupported_version")
}

const fn truncated_error() -> DownloadError {
    validation_error("resume_truncated")
}

const fn unknown_kind_error() -> DownloadError {
    validation_error("resume_unknown_kind")
}

const fn invalid_flags_error() -> DownloadError {
    validation_error("resume_invalid_flags")
}

const fn trailing_bytes_error() -> DownloadError {
    validation_error("resume_trailing_bytes")
}

const fn zero_segment_length_error() -> DownloadError {
    validation_error("resume_zero_segment_length")
}

const fn segment_range_overflow_error() -> DownloadError {
    validation_error("resume_segment_range_overflow")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZERO_DIGEST: Blake3Digest = Blake3Digest::from_bytes([0_u8; 32]);
    const MAX_DIGEST: Blake3Digest = Blake3Digest::from_bytes([0xff_u8; 32]);
    const SAMPLE_DIGEST: Blake3Digest = Blake3Digest::from_bytes([
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ]);

    fn header(
        total_len: u64,
        source_identity: Option<Blake3Digest>,
        expected_file_digest: Option<Blake3Digest>,
        segment_plan_digest: Blake3Digest,
    ) -> ResumeRecord {
        ResumeRecord::Header(ResumeHeader {
            total_len,
            source_identity,
            expected_file_digest,
            segment_plan_digest,
        })
    }

    fn segment(segment_index: u64, offset: u64, length: u64, digest: Blake3Digest) -> ResumeRecord {
        ResumeRecord::Segment(SegmentCheckpoint {
            segment_index,
            offset,
            length,
            digest,
        })
    }

    fn raw_segment(segment_index: u64, offset: u64, length: u64, digest: Blake3Digest) -> Vec<u8> {
        let mut output = Vec::with_capacity(SEGMENT_LEN);
        output.push(RESUME_FORMAT_VERSION);
        output.push(RESUME_KIND_SEGMENT);
        output.extend_from_slice(&segment_index.to_le_bytes());
        output.extend_from_slice(&offset.to_le_bytes());
        output.extend_from_slice(&length.to_le_bytes());
        output.extend_from_slice(digest.as_bytes());
        output
    }

    fn assert_validation_error<T>(result: Result<T, DownloadError>, expected_code: &'static str) {
        let error = match result {
            Ok(_) => panic!("expected validation error {expected_code}"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), expected_code);
        assert_eq!(error.to_string(), format!("validation: {expected_code}"));
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn header_round_trips_for_every_optional_field_combination() {
        let digests = [None, Some(ZERO_DIGEST), Some(MAX_DIGEST)];

        for source_identity in digests {
            for expected_file_digest in digests {
                let record = header(
                    u64::MAX - 17,
                    source_identity,
                    expected_file_digest,
                    MAX_DIGEST,
                );
                let encoded = record.encode().expect("encode header");
                let expected_len = HEADER_MIN_LEN
                    + usize::from(source_identity.is_some()) * Blake3Digest::LENGTH
                    + usize::from(expected_file_digest.is_some()) * Blake3Digest::LENGTH;
                assert_eq!(encoded.len(), expected_len);
                assert_eq!(
                    ResumeRecord::decode(&encoded).expect("decode header"),
                    record
                );
            }
        }
    }

    #[test]
    fn header_round_trips_boundary_values_and_extreme_digests() {
        let records = [
            header(0, None, None, ZERO_DIGEST),
            header(u64::MAX, Some(MAX_DIGEST), Some(ZERO_DIGEST), MAX_DIGEST),
            header(1, Some(SAMPLE_DIGEST), None, SAMPLE_DIGEST),
            header(u64::MAX / 2, None, Some(SAMPLE_DIGEST), ZERO_DIGEST),
        ];

        for record in records {
            let encoded = record.encode().expect("encode header");
            assert!(encoded.len() <= RESUME_MAX_ENCODED_BYTES);
            assert_eq!(
                ResumeRecord::decode(&encoded).expect("decode header"),
                record
            );
        }
    }

    #[test]
    fn segment_round_trips_boundary_values_and_extreme_digests() {
        let records = [
            segment(0, 0, 1, ZERO_DIGEST),
            segment(u64::MAX, u64::MAX - 1, 1, MAX_DIGEST),
            segment(42, 1 << 20, 8 << 20, SAMPLE_DIGEST),
            segment(7, u64::MAX / 2, u64::MAX / 2, ZERO_DIGEST),
        ];

        for record in records {
            let encoded = record.encode().expect("encode segment");
            assert_eq!(encoded.len(), SEGMENT_LEN);
            assert_eq!(
                ResumeRecord::decode(&encoded).expect("decode segment"),
                record
            );
        }
    }

    #[test]
    fn encoded_header_layout_is_exact_little_endian() {
        let record = header(
            0x0102_0304_0506_0708,
            Some(ZERO_DIGEST),
            Some(MAX_DIGEST),
            SAMPLE_DIGEST,
        );
        let encoded = record.encode().expect("encode maximal header");

        assert_eq!(encoded.len(), RESUME_MAX_ENCODED_BYTES);
        assert_eq!(encoded[0], RESUME_FORMAT_VERSION);
        assert_eq!(encoded[1], RESUME_KIND_HEADER);
        assert_eq!(encoded[2], 0b11);
        assert_eq!(&encoded[3..11], &0x0102_0304_0506_0708_u64.to_le_bytes());
        assert_eq!(&encoded[11..43], ZERO_DIGEST.as_bytes());
        assert_eq!(&encoded[43..75], MAX_DIGEST.as_bytes());
        assert_eq!(&encoded[75..107], SAMPLE_DIGEST.as_bytes());
    }

    #[test]
    fn encoded_header_omits_absent_digest_blocks() {
        let encoded = header(99, None, Some(SAMPLE_DIGEST), MAX_DIGEST)
            .encode()
            .expect("encode header with one optional digest");

        assert_eq!(encoded.len(), HEADER_MIN_LEN + Blake3Digest::LENGTH);
        assert_eq!(
            encoded[0..3],
            [RESUME_FORMAT_VERSION, RESUME_KIND_HEADER, 0b10]
        );
        assert_eq!(&encoded[3..11], &99_u64.to_le_bytes());
        assert_eq!(&encoded[11..43], SAMPLE_DIGEST.as_bytes());
        assert_eq!(&encoded[43..75], MAX_DIGEST.as_bytes());

        let source_only = header(99, Some(MAX_DIGEST), None, SAMPLE_DIGEST)
            .encode()
            .expect("encode header with source identity only");
        assert_eq!(source_only.len(), HEADER_MIN_LEN + Blake3Digest::LENGTH);
        assert_eq!(source_only[2], 0b01);
        assert_eq!(&source_only[11..43], MAX_DIGEST.as_bytes());
        assert_eq!(&source_only[43..75], SAMPLE_DIGEST.as_bytes());
    }

    #[test]
    fn encoded_segment_layout_is_exact_little_endian() {
        let record = segment(
            0x0102_0304_0506_0708,
            0x1112_1314_1516_1718,
            0x2122_2324_2526_2728,
            SAMPLE_DIGEST,
        );
        let encoded = record.encode().expect("encode segment");

        assert_eq!(encoded.len(), SEGMENT_LEN);
        assert_eq!(encoded[0], RESUME_FORMAT_VERSION);
        assert_eq!(encoded[1], RESUME_KIND_SEGMENT);
        assert_eq!(&encoded[2..10], &0x0102_0304_0506_0708_u64.to_le_bytes());
        assert_eq!(&encoded[10..18], &0x1112_1314_1516_1718_u64.to_le_bytes());
        assert_eq!(&encoded[18..26], &0x2122_2324_2526_2728_u64.to_le_bytes());
        assert_eq!(&encoded[26..58], SAMPLE_DIGEST.as_bytes());
    }

    #[test]
    fn every_truncated_prefix_returns_resume_truncated() {
        let record = header(123_456, Some(SAMPLE_DIGEST), Some(MAX_DIGEST), ZERO_DIGEST);
        let encoded = record.encode().expect("encode header");
        assert_eq!(encoded.len(), RESUME_MAX_ENCODED_BYTES);

        for cut in 0..encoded.len() {
            assert_validation_error(ResumeRecord::decode(&encoded[..cut]), "resume_truncated");
        }

        let encoded_segment = segment(1, 2, 3, SAMPLE_DIGEST)
            .encode()
            .expect("encode segment");
        for cut in 0..encoded_segment.len() {
            assert_validation_error(
                ResumeRecord::decode(&encoded_segment[..cut]),
                "resume_truncated",
            );
        }
    }

    #[test]
    fn trailing_bytes_and_oversized_inputs_are_rejected() {
        for record in [
            header(42, None, None, SAMPLE_DIGEST),
            segment(0, 0, 42, SAMPLE_DIGEST),
        ] {
            let mut encoded = record.encode().expect("encode record");
            encoded.push(0);
            assert_validation_error(ResumeRecord::decode(&encoded), "resume_trailing_bytes");
        }

        let mut largest = header(42, Some(SAMPLE_DIGEST), Some(MAX_DIGEST), ZERO_DIGEST)
            .encode()
            .expect("encode largest header");
        assert_eq!(largest.len(), RESUME_MAX_ENCODED_BYTES);
        ResumeRecord::decode(&largest).expect("maximum-sized record is valid");
        largest.push(0);
        assert_validation_error(ResumeRecord::decode(&largest), "resume_payload_too_large");

        let oversized = vec![0_u8; RESUME_MAX_ENCODED_BYTES + 1];
        assert_validation_error(ResumeRecord::decode(&oversized), "resume_payload_too_large");
    }

    #[test]
    fn unsupported_versions_are_rejected_for_both_kinds() {
        for record in [
            header(42, None, None, SAMPLE_DIGEST),
            segment(0, 0, 42, SAMPLE_DIGEST),
        ] {
            let encoded = record.encode().expect("encode record");
            for version in [0_u8, 2, 255] {
                let mut corrupted = encoded.clone();
                corrupted[0] = version;
                assert_validation_error(
                    ResumeRecord::decode(&corrupted),
                    "resume_unsupported_version",
                );
            }
        }
    }

    #[test]
    fn unknown_record_kinds_are_rejected() {
        for record in [
            header(42, None, None, SAMPLE_DIGEST),
            segment(0, 0, 42, SAMPLE_DIGEST),
        ] {
            let encoded = record.encode().expect("encode record");
            for kind in [0_u8, 3, 255] {
                let mut corrupted = encoded.clone();
                corrupted[1] = kind;
                assert_validation_error(ResumeRecord::decode(&corrupted), "resume_unknown_kind");
            }
        }
    }

    #[test]
    fn invalid_header_flag_bits_are_rejected() {
        let encoded = header(42, None, None, SAMPLE_DIGEST)
            .encode()
            .expect("encode header");

        for flags in [0x04_u8, 0x08, 0x80, 0xff] {
            let mut corrupted = encoded.clone();
            corrupted[2] = flags;
            assert_validation_error(ResumeRecord::decode(&corrupted), "resume_invalid_flags");
        }
    }

    #[test]
    fn zero_segment_length_is_rejected_during_encode_and_decode() {
        let invalid = segment(0, 100, 0, SAMPLE_DIGEST);
        assert_validation_error(invalid.encode(), "resume_zero_segment_length");

        let raw = raw_segment(0, 100, 0, SAMPLE_DIGEST);
        assert_validation_error(ResumeRecord::decode(&raw), "resume_zero_segment_length");
    }

    #[test]
    fn segment_range_overflow_is_rejected_during_encode_and_decode() {
        let invalid = segment(0, u64::MAX, 1, SAMPLE_DIGEST);
        assert_validation_error(invalid.encode(), "resume_segment_range_overflow");

        let raw = raw_segment(0, u64::MAX, 1, SAMPLE_DIGEST);
        assert_validation_error(ResumeRecord::decode(&raw), "resume_segment_range_overflow");

        let raw = raw_segment(3, u64::MAX - 9, 10, SAMPLE_DIGEST);
        assert_validation_error(ResumeRecord::decode(&raw), "resume_segment_range_overflow");
    }

    #[test]
    fn maximum_non_overflowing_segment_end_is_accepted() {
        let record = segment(0, u64::MAX - 1, 1, MAX_DIGEST);
        let encoded = record.encode().expect("encode boundary segment");
        assert_eq!(
            ResumeRecord::decode(&encoded).expect("decode boundary segment"),
            record
        );
    }

    #[test]
    fn error_codes_and_display_are_stable_and_sanitized() {
        let secret = b"https://secret.invalid/path?token=top-secret";
        let oversized = vec![0_u8; RESUME_MAX_ENCODED_BYTES + 1];
        let error = ResumeRecord::decode(secret).expect_err("invalid version must fail");
        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "resume_unsupported_version");
        assert_eq!(error.to_string(), "validation: resume_unsupported_version");
        assert!(!error.to_string().contains("secret"));
        assert!(!format!("{error:?}").contains("secret"));

        let truncated = [RESUME_FORMAT_VERSION, RESUME_KIND_HEADER, 0b11, 0];
        assert_validation_error(ResumeRecord::decode(&truncated), "resume_truncated");

        let error = ResumeRecord::decode(&oversized).expect_err("oversized input must fail");
        assert_eq!(error.reason_code(), "resume_payload_too_large");
        assert_eq!(error.to_string(), "validation: resume_payload_too_large");
    }

    #[test]
    fn debug_output_contains_only_typed_record_fields() {
        let header_record = header(123, Some(SAMPLE_DIGEST), None, MAX_DIGEST);
        let header_debug = format!("{header_record:?}");
        assert!(header_debug.contains("ResumeHeader"));
        assert!(header_debug.contains("total_len: 123"));
        assert!(header_debug.contains("segment_plan_digest"));

        let segment_record = segment(9, 100, 50, ZERO_DIGEST);
        let segment_debug = format!("{segment_record:?}");
        assert!(segment_debug.contains("SegmentCheckpoint"));
        assert!(segment_debug.contains("segment_index: 9"));
        assert!(segment_debug.contains("offset: 100"));
        assert!(segment_debug.contains("length: 50"));
    }
}
