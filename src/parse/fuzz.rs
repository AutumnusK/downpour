//! Bounded adapters shared by fuzz targets and stable seed tests.
//!
//! The adapter functions keep every fuzzing entry point in safe Rust and
//! return only booleans or bitmasks. Rejected input is never echoed.

use reqwest::StatusCode;
use reqwest::header::{
    ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, ETAG, HeaderMap, HeaderName,
    HeaderValue, LAST_MODIFIED,
};

use crate::http_meta::{
    ByteRange, ETag, HttpDate, ResourceValidator, classify_probe_response, parse_accept_ranges,
    parse_content_length, parse_etag_header, parse_last_modified_header,
    validate_identity_content_encoding, validate_partial_response,
};
use crate::parse::journal::{JournalLimits, scan_journal_bytes};
use crate::parse::resume_record::ResumeRecord;
use crate::parse::{ContentRange, parse_checksums_b3, parse_content_range, parse_retry_after};

const TEXT_INPUT_LIMIT: usize = 64 * 1024;
const JOURNAL_INPUT_LIMIT: usize = 64 * 1024;
const HTTP_METADATA_INPUT_LIMIT: usize = 16 * 1024;
const JOURNAL_FUZZ_LIMITS: JournalLimits = JournalLimits {
    max_payload_bytes: 4096,
    max_file_bytes: JOURNAL_INPUT_LIMIT as u64,
    max_records: 64,
};

pub(crate) const HTTP_ETAG_DIRECT: u16 = 1 << 0;
pub(crate) const HTTP_DATE_DIRECT: u16 = 1 << 1;
pub(crate) const HTTP_CONTENT_RANGE: u16 = 1 << 2;
pub(crate) const HTTP_ETAG_HEADER: u16 = 1 << 3;
pub(crate) const HTTP_LAST_MODIFIED_HEADER: u16 = 1 << 4;
pub(crate) const HTTP_CONTENT_LENGTH: u16 = 1 << 5;
pub(crate) const HTTP_ACCEPT_RANGES: u16 = 1 << 6;
pub(crate) const HTTP_CONTENT_ENCODING: u16 = 1 << 7;
pub(crate) const HTTP_CLASSIFY_OK: u16 = 1 << 8;
pub(crate) const HTTP_CLASSIFY_PARTIAL: u16 = 1 << 9;
pub(crate) const HTTP_CLASSIFY_UNSATISFIED: u16 = 1 << 10;
pub(crate) const HTTP_VALIDATE_PARTIAL: u16 = 1 << 11;

pub(crate) fn content_range(input: &[u8]) -> bool {
    if input.len() > TEXT_INPUT_LIMIT {
        return false;
    }
    std::str::from_utf8(input)
        .ok()
        .and_then(|text| parse_content_range(text).ok())
        .is_some()
}

pub(crate) fn retry_after(input: &[u8]) -> bool {
    if input.len() > TEXT_INPUT_LIMIT {
        return false;
    }
    std::str::from_utf8(input)
        .ok()
        .and_then(|text| parse_retry_after(text).ok())
        .is_some()
}

pub(crate) fn checksums_b3(input: &[u8]) -> bool {
    parse_checksums_b3(input).is_ok()
}

pub(crate) fn journal(input: &[u8]) -> bool {
    if input.len() > JOURNAL_INPUT_LIMIT {
        return false;
    }
    scan_journal_bytes(input, JOURNAL_FUZZ_LIMITS).is_ok()
}

pub(crate) fn resume_record(input: &[u8]) -> bool {
    ResumeRecord::decode(input).is_ok()
}

pub(crate) fn http_metadata(input: &[u8]) -> u16 {
    if input.len() > HTTP_METADATA_INPUT_LIMIT {
        return 0;
    }

    let mut flags = 0_u16;
    if ETag::parse(input).is_ok() {
        flags |= HTTP_ETAG_DIRECT;
    }
    if HttpDate::parse(input).is_ok() {
        flags |= HTTP_DATE_DIRECT;
    }
    if let Ok(text) = std::str::from_utf8(input) {
        if parse_content_range(text).is_ok() {
            flags |= HTTP_CONTENT_RANGE;
        }
    }

    let mut parts = input.split(|&byte| byte == b'|');
    let content_range = header_value(parts.next());
    let content_length = header_value(parts.next());
    let etag = header_value(parts.next());
    let last_modified = header_value(parts.next());
    let accept_ranges = header_value(parts.next());
    let content_encoding = header_value(parts.next());

    let content_range_only = single_header(CONTENT_RANGE, &content_range);
    let content_length_only = single_header(CONTENT_LENGTH, &content_length);
    let etag_only = single_header(ETAG, &etag);
    let last_modified_only = single_header(LAST_MODIFIED, &last_modified);
    let accept_ranges_only = single_header(ACCEPT_RANGES, &accept_ranges);
    let content_encoding_only = single_header(CONTENT_ENCODING, &content_encoding);

    if parse_etag_header(&etag_only).ok().flatten().is_some() {
        flags |= HTTP_ETAG_HEADER;
    }
    if parse_last_modified_header(&last_modified_only)
        .ok()
        .flatten()
        .is_some()
    {
        flags |= HTTP_LAST_MODIFIED_HEADER;
    }
    if parse_content_length(&content_length_only)
        .ok()
        .flatten()
        .is_some()
    {
        flags |= HTTP_CONTENT_LENGTH;
    }
    if matches!(parse_accept_ranges(&accept_ranges_only), Ok(Some(_))) {
        flags |= HTTP_ACCEPT_RANGES;
    }
    if validate_identity_content_encoding(&content_encoding_only).is_ok() {
        flags |= HTTP_CONTENT_ENCODING;
    }

    let combined = combined_headers(
        &content_range,
        &content_length,
        &etag,
        &last_modified,
        &accept_ranges,
        &content_encoding,
    );
    if classify_probe_response(StatusCode::OK, &combined).is_ok() {
        flags |= HTTP_CLASSIFY_OK;
    }
    if classify_probe_response(StatusCode::PARTIAL_CONTENT, &combined).is_ok() {
        flags |= HTTP_CLASSIFY_PARTIAL;
    }
    if classify_probe_response(StatusCode::RANGE_NOT_SATISFIABLE, &combined).is_ok() {
        flags |= HTTP_CLASSIFY_UNSATISFIED;
    }

    if validate_partial_from_headers(&combined) {
        flags |= HTTP_VALIDATE_PARTIAL;
    }

    let _ = parse_content_range_header(&content_range_only);
    let _ = parse_etag_header(&duplicated_header(ETAG, &etag));
    let _ = parse_last_modified_header(&duplicated_header(LAST_MODIFIED, &last_modified));
    let _ = parse_content_length(&duplicated_header(CONTENT_LENGTH, &content_length));
    let _ = parse_accept_ranges(&duplicated_header(ACCEPT_RANGES, &accept_ranges));
    let _ =
        validate_identity_content_encoding(&duplicated_header(CONTENT_ENCODING, &content_encoding));

    flags
}

fn header_value(part: Option<&[u8]>) -> Option<HeaderValue> {
    let part = part.filter(|value| !value.is_empty())?;
    HeaderValue::from_bytes(part).ok()
}

fn single_header(name: HeaderName, value: &Option<HeaderValue>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(value) = value {
        headers.insert(name, value.clone());
    }
    headers
}

fn duplicated_header(name: HeaderName, value: &Option<HeaderValue>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(value) = value {
        headers.append(name.clone(), value.clone());
        headers.append(name, value.clone());
    }
    headers
}

fn combined_headers(
    content_range: &Option<HeaderValue>,
    content_length: &Option<HeaderValue>,
    etag: &Option<HeaderValue>,
    last_modified: &Option<HeaderValue>,
    accept_ranges: &Option<HeaderValue>,
    content_encoding: &Option<HeaderValue>,
) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in [
        (CONTENT_RANGE, content_range),
        (CONTENT_LENGTH, content_length),
        (ETAG, etag),
        (LAST_MODIFIED, last_modified),
        (ACCEPT_RANGES, accept_ranges),
        (CONTENT_ENCODING, content_encoding),
    ] {
        if let Some(value) = value {
            headers.insert(name, value.clone());
        }
    }
    headers
}

fn parse_content_range_header(headers: &HeaderMap) -> Option<ContentRange> {
    let value = headers.get(CONTENT_RANGE)?;
    let text = std::str::from_utf8(value.as_bytes()).ok()?;
    parse_content_range(text).ok()
}

fn validate_partial_from_headers(headers: &HeaderMap) -> bool {
    let Some(ContentRange::Bytes {
        start,
        end,
        complete_length,
    }) = parse_content_range_header(headers)
    else {
        return false;
    };
    let Some(length) = end
        .checked_sub(start)
        .and_then(|difference| difference.checked_add(1))
    else {
        return false;
    };
    let Ok(requested) = ByteRange::new(start, length) else {
        return false;
    };
    let expected = parse_etag_header(headers)
        .ok()
        .flatten()
        .filter(ETag::is_strong)
        .map(ResourceValidator::StrongEtag)
        .or_else(|| {
            parse_last_modified_header(headers)
                .ok()
                .flatten()
                .map(ResourceValidator::LastModified)
        });
    let Some(expected) = expected else {
        return false;
    };

    validate_partial_response(
        StatusCode::PARTIAL_CONTENT,
        headers,
        requested,
        complete_length,
        &expected,
    )
    .is_ok()
}
