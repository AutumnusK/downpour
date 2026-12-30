//! Stable seed, truncation, and mutation tests for parser fuzz targets.

use std::fs;
use std::path::Path;

use crate::DownloadErrorKind;
use crate::parse::journal::{JournalLimits, scan_journal_bytes};
use crate::parse::resume_record::ResumeRecord;

use super::fuzz as fuzz_support;

const TEXT_INPUT_LIMIT: usize = 64 * 1024;
const HTTP_METADATA_INPUT_LIMIT: usize = 16 * 1024;
const JOURNAL_SEED_LIMITS: JournalLimits = JournalLimits {
    max_payload_bytes: 4096,
    max_file_bytes: 64 * 1024,
    max_records: 64,
};

const CONTENT_RANGE_SEEDS: &[(&str, bool)] = &[
    ("content_range/valid_known.bin", true),
    ("content_range/valid_unknown.bin", true),
    ("content_range/unsatisfied.bin", true),
    ("content_range/overflow.bin", false),
    ("content_range/malformed.bin", false),
    ("content_range/unicode.bin", false),
];

const RETRY_AFTER_SEEDS: &[(&str, bool)] = &[
    ("retry_after/delay.bin", true),
    ("retry_after/date.bin", true),
    ("retry_after/delay_max.bin", true),
    ("retry_after/overflow.bin", false),
    ("retry_after/invalid_date.bin", false),
    ("retry_after/obsolete_date.bin", false),
    ("retry_after/utf8.bin", false),
];

const CHECKSUMS_B3_SEEDS: &[(&str, bool)] = &[
    ("checksums_b3/lower.bin", true),
    ("checksums_b3/upper_crlf.bin", true),
    ("checksums_b3/mixed_lf.bin", true),
    ("checksums_b3/bad_hex.bin", false),
    ("checksums_b3/short.bin", false),
    ("checksums_b3/trailing_junk.bin", false),
    ("checksums_b3/bom.bin", false),
];

const RESUME_SEEDS: &[(&str, bool)] = &[
    ("resume_record/header_min.bin", true),
    ("resume_record/header_max.bin", true),
    ("resume_record/segment.bin", true),
    ("resume_record/truncated.bin", false),
    ("resume_record/invalid_flags.bin", false),
    ("resume_record/trailing.bin", false),
    ("resume_record/zero_length_segment.bin", false),
    ("resume_record/overflow_segment.bin", false),
];

const JOURNAL_SEEDS: &[&str] = &[
    "journal/bad_checksum.bin",
    "journal/bad_magic.bin",
    "journal/bad_version.bin",
    "journal/complete_payload_too_large.bin",
    "journal/empty.bin",
    "journal/multi_frame.bin",
    "journal/oversized_claim.bin",
    "journal/sequence_gap.bin",
    "journal/single_frame.bin",
    "journal/truncated_header.bin",
    "journal/truncated_payload.bin",
];

const HTTP_METADATA_SEEDS: &[&str] = &[
    "http_metadata/accept_ranges_header.bin",
    "http_metadata/content_encoding_header.bin",
    "http_metadata/content_length_header.bin",
    "http_metadata/content_range_raw.bin",
    "http_metadata/control_bytes.bin",
    "http_metadata/date_raw.bin",
    "http_metadata/etag_header.bin",
    "http_metadata/etag_raw.bin",
    "http_metadata/invalid_encoding.bin",
    "http_metadata/partial_response.bin",
    "http_metadata/unsatisfied_response.bin",
    "http_metadata/weak_etag_raw.bin",
];

fn seed_bytes(relative: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join("fuzz_seeds")
        .join(relative);
    fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "failed to read fuzz seed {}: {error}",
            path.to_string_lossy()
        )
    })
}

fn next_random(state: &mut u64) -> u64 {
    let mut value = *state;
    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;
    *state = value;
    value
}

fn assert_classification(seeds: &[(&str, bool)], parse: impl Fn(&[u8]) -> bool) {
    for (relative, expected) in seeds {
        let input = seed_bytes(relative);
        assert_eq!(parse(&input), *expected, "seed {relative}");
    }
}

fn for_each_variant(seeds: &[Vec<u8>], mut visit: impl FnMut(&[u8])) {
    for seed in seeds {
        visit(seed);
        for length in 0..seed.len() {
            visit(&seed[..length]);
        }

        let flip_limit = seed.len().min(128);
        for offset in 0..flip_limit {
            for bit in 0..8 {
                let mut mutated = seed.clone();
                mutated[offset] ^= 1_u8 << bit;
                visit(&mutated);
            }
        }
    }
}

#[test]
fn committed_parser_seeds_keep_expected_classification() {
    assert_classification(CONTENT_RANGE_SEEDS, fuzz_support::content_range);
    assert_classification(RETRY_AFTER_SEEDS, fuzz_support::retry_after);
    assert_classification(CHECKSUMS_B3_SEEDS, fuzz_support::checksums_b3);
    assert_classification(RESUME_SEEDS, fuzz_support::resume_record);
}

#[test]
fn committed_http_metadata_seeds_cover_each_parser_path() {
    let raw_etag = seed_bytes("http_metadata/etag_raw.bin");
    assert_ne!(
        fuzz_support::http_metadata(&raw_etag) & fuzz_support::HTTP_ETAG_DIRECT,
        0
    );

    let raw_date = seed_bytes("http_metadata/date_raw.bin");
    assert_ne!(
        fuzz_support::http_metadata(&raw_date) & fuzz_support::HTTP_DATE_DIRECT,
        0
    );

    let raw_range = seed_bytes("http_metadata/content_range_raw.bin");
    assert_ne!(
        fuzz_support::http_metadata(&raw_range) & fuzz_support::HTTP_CONTENT_RANGE,
        0
    );

    let etag_header = seed_bytes("http_metadata/etag_header.bin");
    assert_ne!(
        fuzz_support::http_metadata(&etag_header) & fuzz_support::HTTP_ETAG_HEADER,
        0
    );

    let content_length = seed_bytes("http_metadata/content_length_header.bin");
    assert_ne!(
        fuzz_support::http_metadata(&content_length) & fuzz_support::HTTP_CONTENT_LENGTH,
        0
    );

    let accept_ranges = seed_bytes("http_metadata/accept_ranges_header.bin");
    assert_ne!(
        fuzz_support::http_metadata(&accept_ranges) & fuzz_support::HTTP_ACCEPT_RANGES,
        0
    );

    let content_encoding = seed_bytes("http_metadata/content_encoding_header.bin");
    assert_ne!(
        fuzz_support::http_metadata(&content_encoding) & fuzz_support::HTTP_CONTENT_ENCODING,
        0
    );

    let partial = seed_bytes("http_metadata/partial_response.bin");
    let partial_flags = fuzz_support::http_metadata(&partial);
    for expected in [
        fuzz_support::HTTP_ETAG_HEADER,
        fuzz_support::HTTP_LAST_MODIFIED_HEADER,
        fuzz_support::HTTP_CONTENT_LENGTH,
        fuzz_support::HTTP_ACCEPT_RANGES,
        fuzz_support::HTTP_CONTENT_ENCODING,
        fuzz_support::HTTP_CLASSIFY_OK,
        fuzz_support::HTTP_CLASSIFY_PARTIAL,
        fuzz_support::HTTP_VALIDATE_PARTIAL,
    ] {
        assert_ne!(partial_flags & expected, 0);
    }

    let unsatisfied = seed_bytes("http_metadata/unsatisfied_response.bin");
    assert_ne!(
        fuzz_support::http_metadata(&unsatisfied) & fuzz_support::HTTP_CLASSIFY_UNSATISFIED,
        0
    );
}

#[test]
fn committed_journal_seeds_exercise_valid_and_damaged_paths() {
    let scan = |relative: &str| {
        let input = seed_bytes(relative);
        scan_journal_bytes(&input, JOURNAL_SEED_LIMITS)
    };

    let empty = scan("journal/empty.bin").expect("empty journal is valid");
    assert!(empty.frames.is_empty());
    assert_eq!(empty.valid_bytes, 0);
    assert!(empty.damaged_tail.is_none());

    let single = scan("journal/single_frame.bin").expect("single frame journal is valid");
    assert_eq!(single.frames.len(), 1);
    assert_eq!(single.frames[0].sequence, 1);
    assert_eq!(single.frames[0].payload, b"checkpoint");
    assert_eq!(single.valid_bytes, 64);
    assert!(single.damaged_tail.is_none());

    let multi = scan("journal/multi_frame.bin").expect("multi frame journal is valid");
    assert_eq!(multi.frames.len(), 3);
    assert_eq!(multi.frames[0].payload, b"header");
    assert!(multi.frames[1].payload.is_empty());
    assert_eq!(multi.frames[2].payload, b"segment");
    assert!(multi.damaged_tail.is_none());

    let damaged = [
        (
            "journal/bad_checksum.bin",
            DownloadErrorKind::Integrity,
            "journal_checksum_mismatch",
        ),
        (
            "journal/bad_magic.bin",
            DownloadErrorKind::Integrity,
            "journal_bad_magic",
        ),
        (
            "journal/bad_version.bin",
            DownloadErrorKind::Integrity,
            "journal_unsupported_version",
        ),
        (
            "journal/oversized_claim.bin",
            DownloadErrorKind::Validation,
            "journal_payload_too_large",
        ),
        (
            "journal/sequence_gap.bin",
            DownloadErrorKind::Integrity,
            "journal_sequence_mismatch",
        ),
        (
            "journal/truncated_header.bin",
            DownloadErrorKind::Integrity,
            "journal_truncated_header",
        ),
        (
            "journal/truncated_payload.bin",
            DownloadErrorKind::Integrity,
            "journal_truncated_payload",
        ),
    ];
    for (relative, kind, reason) in damaged {
        let scan = scan(relative).expect("damaged tail remains parseable");
        let damage = scan.damaged_tail.expect("damage must be recorded");
        assert_eq!(damage.error.kind(), kind, "seed {relative}");
        assert_eq!(damage.error.reason_code(), reason, "seed {relative}");
    }

    let error = scan("journal/complete_payload_too_large.bin")
        .expect_err("complete oversized payload must be a hard error");
    assert_eq!(error.kind(), DownloadErrorKind::Validation);
    assert_eq!(error.reason_code(), "journal_payload_too_large");
}

#[test]
fn committed_resume_seeds_decode_to_expected_records() {
    let header = seed_bytes("resume_record/header_max.bin");
    match ResumeRecord::decode(&header).expect("header seed decodes") {
        ResumeRecord::Header(header) => assert_eq!(header.total_len, u64::MAX),
        ResumeRecord::Segment(_) => panic!("expected resume header"),
    }

    let segment = seed_bytes("resume_record/segment.bin");
    match ResumeRecord::decode(&segment).expect("segment seed decodes") {
        ResumeRecord::Segment(segment) => {
            assert_eq!(segment.segment_index, 0);
            assert_eq!(segment.length, 64);
        }
        ResumeRecord::Header(_) => panic!("expected segment checkpoint"),
    }

    let invalid = seed_bytes("resume_record/invalid_flags.bin");
    let error = ResumeRecord::decode(&invalid).expect_err("reserved flags must fail");
    assert_eq!(error.kind(), DownloadErrorKind::Validation);
    assert_eq!(error.reason_code(), "resume_invalid_flags");
}

#[test]
fn fuzz_seed_prefixes_and_mutations_are_panic_free() {
    let content_range_inputs: Vec<Vec<u8>> = CONTENT_RANGE_SEEDS
        .iter()
        .map(|(relative, _)| seed_bytes(relative))
        .collect();
    for_each_variant(&content_range_inputs, |input| {
        let _ = fuzz_support::content_range(input);
    });

    let retry_after_inputs: Vec<Vec<u8>> = RETRY_AFTER_SEEDS
        .iter()
        .map(|(relative, _)| seed_bytes(relative))
        .collect();
    for_each_variant(&retry_after_inputs, |input| {
        let _ = fuzz_support::retry_after(input);
    });

    let checksum_inputs: Vec<Vec<u8>> = CHECKSUMS_B3_SEEDS
        .iter()
        .map(|(relative, _)| seed_bytes(relative))
        .collect();
    for_each_variant(&checksum_inputs, |input| {
        let _ = fuzz_support::checksums_b3(input);
    });

    let resume_inputs: Vec<Vec<u8>> = RESUME_SEEDS
        .iter()
        .map(|(relative, _)| seed_bytes(relative))
        .collect();
    for_each_variant(&resume_inputs, |input| {
        let _ = fuzz_support::resume_record(input);
    });

    let journal_inputs: Vec<Vec<u8>> = JOURNAL_SEEDS.iter().map(|path| seed_bytes(path)).collect();
    for_each_variant(&journal_inputs, |input| {
        let _ = fuzz_support::journal(input);
    });

    let http_inputs: Vec<Vec<u8>> = HTTP_METADATA_SEEDS
        .iter()
        .map(|path| seed_bytes(path))
        .collect();
    for_each_variant(&http_inputs, |input| {
        let _ = fuzz_support::http_metadata(input);
    });
}

#[test]
fn fuzz_adapters_enforce_input_and_allocation_bounds() {
    let oversized_text = vec![b'0'; TEXT_INPUT_LIMIT + 1];
    assert!(!fuzz_support::content_range(&oversized_text));
    assert!(!fuzz_support::retry_after(&oversized_text));
    assert!(!fuzz_support::checksums_b3(&oversized_text));
    assert!(!fuzz_support::resume_record(&oversized_text));

    let oversized_journal = vec![0_u8; TEXT_INPUT_LIMIT + 1];
    assert!(!fuzz_support::journal(&oversized_journal));

    let oversized_http = vec![b'a'; HTTP_METADATA_INPUT_LIMIT + 1];
    assert_eq!(fuzz_support::http_metadata(&oversized_http), 0);

    assert!(!fuzz_support::content_range(&[]));
    assert!(!fuzz_support::retry_after(&[]));
    assert!(!fuzz_support::checksums_b3(&[]));
    assert!(fuzz_support::journal(&[]));
    assert!(!fuzz_support::resume_record(&[]));
}

#[test]
fn deterministic_pseudo_random_inputs_are_panic_free() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    for iteration in 0..4096_u32 {
        let length = usize::try_from(next_random(&mut state) % 512).expect("small length");
        let mut input = vec![0_u8; length];
        let printable = iteration.is_multiple_of(2);
        for byte in &mut input {
            let random = next_random(&mut state);
            *byte = if printable {
                b' ' + u8::try_from(random % 95).expect("ASCII range fits u8")
            } else {
                u8::try_from(random & 0xff).expect("byte mask fits u8")
            };
        }

        let _ = fuzz_support::content_range(&input);
        let _ = fuzz_support::retry_after(&input);
        let _ = fuzz_support::checksums_b3(&input);
        let _ = fuzz_support::journal(&input);
        let _ = fuzz_support::resume_record(&input);
        let _ = fuzz_support::http_metadata(&input);
    }
}
