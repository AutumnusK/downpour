//! Versioned resume journal payload encoding and decoding.
//!
//! The wire format and strict validation live in the crate-private parser
//! layer so the file engine and fuzzing adapters use the same implementation.

pub(crate) use crate::parse::resume_record::{ResumeHeader, ResumeRecord, SegmentCheckpoint};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{DownloadError, DownloadErrorKind};
    use crate::parse::resume_record::{HEADER_MIN_LEN, SEGMENT_LEN};
    use crate::parse::resume_record::{
        RESUME_FORMAT_VERSION, RESUME_KIND_HEADER, RESUME_KIND_SEGMENT, RESUME_MAX_ENCODED_BYTES,
    };
    use crate::verify::Blake3Digest;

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
