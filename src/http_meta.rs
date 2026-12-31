//! HTTP response metadata, validators, and byte-range validation.
//!
//! This module treats every header as untrusted input. Parsing and validation
//! return sanitized [`DownloadError`] values and never include header values,
//! URLs, paths, or upstream text.

use reqwest::StatusCode;
use reqwest::header::{
    ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, ETAG, HeaderMap, HeaderName,
    HeaderValue, LAST_MODIFIED,
};

use crate::error::{DownloadError, DownloadErrorKind};
use crate::parse::{ContentRange, RetryAfter, parse_content_range, parse_retry_after};

/// A parsed RFC 9110 entity tag.
///
/// The tag retains its wire representation so opaque bytes, including
/// non-UTF-8 `obs-text`, round-trip without loss. Strong and weak tags compare
/// byte-for-byte and remain distinct.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ETag {
    value: HeaderValue,
    weak: bool,
}

impl ETag {
    /// Parses a strong or weak entity tag from its complete field value.
    ///
    /// The weak prefix `W/` is case-sensitive. Opaque tag bytes must satisfy
    /// RFC 9110 `etagc`, so spaces, quotes, control bytes, and surrounding
    /// whitespace are rejected.
    ///
    /// # Errors
    ///
    /// Returns a sanitized [`DownloadErrorKind::Validation`] error when the
    /// value is not a well-formed entity tag.
    pub fn parse(value: &[u8]) -> Result<Self, DownloadError> {
        let (weak, rest) = match value.strip_prefix(b"W/") {
            Some(rest) => (true, rest),
            None => (false, value),
        };
        let Some(opaque) = rest
            .strip_prefix(b"\"")
            .and_then(|rest| rest.strip_suffix(b"\""))
        else {
            return Err(validation("invalid_etag"));
        };
        if !opaque.iter().copied().all(is_etagc) {
            return Err(validation("invalid_etag"));
        }

        let value = HeaderValue::from_bytes(value).map_err(|_| validation("invalid_etag"))?;
        Ok(Self { value, weak })
    }

    /// Formats a strong entity tag from raw opaque-tag bytes.
    ///
    /// The `opaque_tag` argument contains the bytes inside the quotes, without
    /// quotes or a weak prefix.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadErrorKind::Input`] if `opaque_tag` contains a byte
    /// that is not allowed by RFC 9110 `etagc`.
    #[cfg(test)]
    pub fn strong(opaque_tag: &[u8]) -> Result<Self, DownloadError> {
        Self::from_opaque(false, opaque_tag)
    }

    /// Formats a weak entity tag from raw opaque-tag bytes.
    ///
    /// The `opaque_tag` argument contains the bytes inside the quotes, without
    /// quotes or a weak prefix.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadErrorKind::Input`] if `opaque_tag` contains a byte
    /// that is not allowed by RFC 9110 `etagc`.
    #[cfg(test)]
    pub fn weak(opaque_tag: &[u8]) -> Result<Self, DownloadError> {
        Self::from_opaque(true, opaque_tag)
    }

    #[cfg(test)]
    fn from_opaque(weak: bool, opaque_tag: &[u8]) -> Result<Self, DownloadError> {
        if !opaque_tag.iter().copied().all(is_etagc) {
            return Err(input("invalid_etag"));
        }

        let mut bytes = Vec::with_capacity(opaque_tag.len() + 5);
        if weak {
            bytes.extend_from_slice(b"W/");
        }
        bytes.push(b'"');
        bytes.extend_from_slice(opaque_tag);
        bytes.push(b'"');

        let value = HeaderValue::from_bytes(&bytes).map_err(|_| input("invalid_etag"))?;
        Ok(Self { value, weak })
    }

    /// Returns `true` for a weak entity tag.
    #[must_use]
    #[cfg(test)]
    pub const fn is_weak(&self) -> bool {
        self.weak
    }

    /// Returns `true` for a strong entity tag.
    #[must_use]
    pub const fn is_strong(&self) -> bool {
        !self.weak
    }

    /// Returns the complete wire-form bytes, including quotes and any `W/`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.value.as_bytes()
    }

    /// Returns the opaque tag bytes inside the quotes.
    #[must_use]
    #[cfg(test)]
    pub fn opaque_tag(&self) -> &[u8] {
        let bytes = self.value.as_bytes();
        let start = if self.weak { 3 } else { 1 };
        &bytes[start..bytes.len() - 1]
    }

    /// Returns a cloned header value containing the complete wire form.
    #[must_use]
    pub fn to_header_value(&self) -> HeaderValue {
        self.value.clone()
    }
}

/// A validated IMF-fixdate HTTP date, as used by `Last-Modified`.
///
/// Only the canonical 29-byte GMT form is accepted. Obsolete HTTP date formats
/// are rejected.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct HttpDate {
    value: HeaderValue,
}

impl HttpDate {
    /// Parses and validates an IMF-fixdate HTTP date.
    ///
    /// # Errors
    ///
    /// Returns a sanitized [`DownloadErrorKind::Validation`] error for malformed
    /// dates, invalid calendar values, mismatched weekdays, obsolete date
    /// formats, surrounding whitespace, or non-ASCII bytes.
    pub fn parse(value: &[u8]) -> Result<Self, DownloadError> {
        let text = std::str::from_utf8(value).map_err(|_| validation("invalid_http_date"))?;
        match parse_retry_after(text) {
            Ok(RetryAfter::Date(_)) => {
                let value =
                    HeaderValue::from_bytes(value).map_err(|_| validation("invalid_http_date"))?;
                Ok(Self { value })
            }
            Ok(RetryAfter::Delay(_)) | Err(_) => Err(validation("invalid_http_date")),
        }
    }

    /// Returns the canonical IMF-fixdate bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.value.as_bytes()
    }

    /// Returns a cloned header value containing the canonical date.
    #[must_use]
    pub fn to_header_value(&self) -> HeaderValue {
        self.value.clone()
    }
}

/// A parsed `Accept-Ranges` field value.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum AcceptRanges {
    /// The server advertises support for byte ranges.
    Bytes,
    /// The server explicitly advertises `none`.
    None,
    /// The server advertises only range units other than `bytes`.
    Other,
}

/// Parses the optional `Accept-Ranges` response field.
///
/// Multiple field lines and comma-separated tokens are combined. Token names
/// are matched case-insensitively. `none` must appear alone. A response that
/// advertises both `bytes` and another range unit is classified as
/// [`AcceptRanges::Bytes`].
///
/// # Errors
///
/// Returns [`DownloadErrorKind::Validation`] for empty values, invalid token
/// syntax, an empty list element, or `none` combined with a range unit.
pub fn parse_accept_ranges(headers: &HeaderMap) -> Result<Option<AcceptRanges>, DownloadError> {
    let mut saw_any = false;
    let mut saw_bytes = false;
    let mut saw_other = false;
    let mut none_tokens = 0_usize;

    for value in headers.get_all(&ACCEPT_RANGES) {
        saw_any = true;
        for raw_token in value.as_bytes().split(|&byte| byte == b',') {
            let token = trim_ows(raw_token);
            if token.is_empty() || !token.iter().copied().all(is_tchar) {
                return Err(validation("invalid_accept_ranges"));
            }

            if token.eq_ignore_ascii_case(b"bytes") {
                saw_bytes = true;
            } else if token.eq_ignore_ascii_case(b"none") {
                none_tokens += 1;
            } else {
                saw_other = true;
            }
        }
    }

    if !saw_any {
        return Ok(None);
    }
    if none_tokens > 0 {
        if none_tokens != 1 || saw_bytes || saw_other {
            return Err(validation("invalid_accept_ranges"));
        }
        return Ok(Some(AcceptRanges::None));
    }
    if saw_bytes {
        Ok(Some(AcceptRanges::Bytes))
    } else {
        Ok(Some(AcceptRanges::Other))
    }
}

/// Parses a single optional `ETag` response field.
///
/// # Errors
///
/// Returns [`DownloadErrorKind::Validation`] when the field is duplicated or
/// its value is not a valid strong or weak entity tag.
pub fn parse_etag_header(headers: &HeaderMap) -> Result<Option<ETag>, DownloadError> {
    let Some(value) = single_header(headers, &ETAG, "duplicate_etag")? else {
        return Ok(None);
    };
    ETag::parse(value.as_bytes()).map(Some)
}

/// Parses a single optional `Last-Modified` response field.
///
/// # Errors
///
/// Returns [`DownloadErrorKind::Validation`] when the field is duplicated or
/// its value is not a canonical IMF-fixdate HTTP date.
pub fn parse_last_modified_header(headers: &HeaderMap) -> Result<Option<HttpDate>, DownloadError> {
    let Some(value) = single_header(headers, &LAST_MODIFIED, "duplicate_last_modified")? else {
        return Ok(None);
    };
    HttpDate::parse(value.as_bytes()).map(Some)
}

/// Parses the optional `Content-Length` response field.
///
/// Leading and trailing optional whitespace around each decimal token is
/// ignored. Repeated field lines and comma-separated duplicates are rejected
/// even when their values are identical. Different values produce a distinct
/// conflicting-length error.
///
/// # Errors
///
/// Returns [`DownloadErrorKind::Validation`] for malformed, overflowing,
/// duplicate, or conflicting values.
pub fn parse_content_length(headers: &HeaderMap) -> Result<Option<u64>, DownloadError> {
    let mut values = headers.get_all(&CONTENT_LENGTH).iter().peekable();
    if values.peek().is_none() {
        return Ok(None);
    }

    let mut parsed = Vec::new();
    for value in values {
        for raw_token in value.as_bytes().split(|&byte| byte == b',') {
            let token = trim_ows(raw_token);
            if token.is_empty() || !token.iter().all(u8::is_ascii_digit) {
                return Err(validation("invalid_content_length"));
            }
            parsed.push(parse_content_length_digits(token)?);
        }
    }

    let Some(&first) = parsed.first() else {
        return Err(validation("invalid_content_length"));
    };
    if parsed.iter().any(|&value| value != first) {
        return Err(validation("conflicting_content_length"));
    }
    if parsed.len() > 1 {
        return Err(validation("duplicate_content_length"));
    }
    Ok(Some(first))
}

/// Validates that every `Content-Encoding` value is identity-only.
///
/// An absent field is treated as identity. Multiple field lines and
/// comma-separated lists are supported, with case-insensitive coding names and
/// optional whitespace around list elements. Every listed coding must be
/// `identity`; any other coding is rejected because byte-range semantics no
/// longer match the encoded response body.
///
/// # Errors
///
/// Returns [`DownloadErrorKind::Validation`] for empty or malformed list
/// elements and for any non-identity coding.
pub fn validate_identity_content_encoding(headers: &HeaderMap) -> Result<(), DownloadError> {
    for value in headers.get_all(&CONTENT_ENCODING) {
        for raw_token in value.as_bytes().split(|&byte| byte == b',') {
            let token = trim_ows(raw_token);
            if token.is_empty() || !token.iter().copied().all(is_tchar) {
                return Err(validation("invalid_content_encoding"));
            }
            if !token.eq_ignore_ascii_case(b"identity") {
                return Err(validation("unsupported_content_encoding"));
            }
        }
    }
    Ok(())
}

/// A validated non-empty half-open byte range `[offset, offset + length)`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ByteRange {
    offset: u64,
    length: u64,
}

impl ByteRange {
    /// Creates a non-empty byte range.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadErrorKind::Input`] when `length` is zero or when
    /// `offset + length` exceeds `u64::MAX`.
    pub const fn new(offset: u64, length: u64) -> Result<Self, DownloadError> {
        if length == 0 {
            return Err(input("zero_length_range"));
        }
        if offset.checked_add(length).is_none() {
            return Err(input("range_overflow"));
        }
        Ok(Self { offset, length })
    }

    /// Returns the first byte offset.
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// Returns the number of bytes in the range.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// Returns the exclusive end offset.
    #[must_use]
    pub const fn end_exclusive(&self) -> u64 {
        self.offset + self.length
    }

    /// Returns the inclusive end byte position used by HTTP `Range`.
    #[must_use]
    pub const fn inclusive_end(&self) -> u64 {
        self.end_exclusive() - 1
    }

    /// Formats this range as a `Range: bytes=start-end` header value.
    ///
    /// The returned value is suitable for the `Range` request header.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadErrorKind::Internal`] only if formatting a validated
    /// decimal range unexpectedly fails.
    pub fn to_header_value(self) -> Result<HeaderValue, DownloadError> {
        let value = format!("bytes={}-{}", self.offset, self.inclusive_end());
        HeaderValue::from_str(&value).map_err(|_| internal("range_header_format"))
    }
}

/// Builds a `Range` request header value from checked `(offset, length)`.
///
/// # Errors
///
/// Returns [`DownloadErrorKind::Input`] for a zero-length range or checked
/// addition overflow, and [`DownloadErrorKind::Internal`] only if formatting
/// the validated range unexpectedly fails.
#[cfg(test)]
pub fn range_header_value(offset: u64, length: u64) -> Result<HeaderValue, DownloadError> {
    ByteRange::new(offset, length)?.to_header_value()
}

/// A validator that may be used in an `If-Range` request header.
///
/// Weak entity tags are intentionally not representable because RFC 9110
/// requires `If-Range` to contain a strong validator.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum ResourceValidator {
    /// A strong entity tag.
    StrongEtag(ETag),
    /// A validated `Last-Modified` HTTP date.
    LastModified(HttpDate),
}

impl ResourceValidator {
    /// Returns the header value to send in `If-Range`.
    #[must_use]
    pub fn to_header_value(&self) -> HeaderValue {
        match self {
            Self::StrongEtag(etag) => etag.to_header_value(),
            Self::LastModified(date) => date.to_header_value(),
        }
    }
}

/// Validators extracted from a response, in `If-Range` preference order.
///
/// A usable validator is selected as follows:
///
/// 1. a strong `ETag`;
/// 2. otherwise, a valid `Last-Modified` date.
///
/// A weak `ETag` is retained for inspection but is never selected as an
/// `If-Range` validator. If a weak tag is accompanied by `Last-Modified`, the
/// date is selected instead. If no usable validator exists, no `If-Range`
/// value is produced.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ResourceValidators {
    etag: Option<ETag>,
    last_modified: Option<HttpDate>,
}

impl ResourceValidators {
    /// Extracts validators from `ETag` and `Last-Modified` response headers.
    ///
    /// Both fields are parsed when present, so malformed or duplicate values
    /// are rejected even if another validator would have been selected.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadErrorKind::Validation`] for duplicate fields or
    /// malformed validator values.
    pub fn from_headers(headers: &HeaderMap) -> Result<Self, DownloadError> {
        Ok(Self {
            etag: parse_etag_header(headers)?,
            last_modified: parse_last_modified_header(headers)?,
        })
    }

    /// Returns the response entity tag, including a weak tag.
    #[must_use]
    #[cfg(test)]
    pub fn etag(&self) -> Option<&ETag> {
        self.etag.as_ref()
    }

    /// Returns the response entity tag only when it is strong.
    #[must_use]
    pub fn strong_etag(&self) -> Option<&ETag> {
        self.etag.as_ref().filter(|etag| etag.is_strong())
    }

    /// Returns the validated `Last-Modified` date.
    #[must_use]
    pub fn last_modified(&self) -> Option<&HttpDate> {
        self.last_modified.as_ref()
    }

    /// Selects the validator to use in `If-Range`.
    ///
    /// A strong `ETag` takes precedence over `Last-Modified`. A weak `ETag`
    /// never takes precedence and is ignored when a date is available.
    #[must_use]
    pub fn selected_validator(&self) -> Option<ResourceValidator> {
        if let Some(etag) = self.strong_etag() {
            Some(ResourceValidator::StrongEtag(etag.clone()))
        } else {
            self.last_modified
                .clone()
                .map(ResourceValidator::LastModified)
        }
    }

    /// Produces the optional `If-Range` header value for this response.
    ///
    /// Returns `None` when only a weak `ETag` is available or when no
    /// validator was present.
    #[must_use]
    #[cfg(test)]
    pub fn if_range_value(&self) -> Option<HeaderValue> {
        self.selected_validator()
            .map(|validator| validator.to_header_value())
    }

    /// Checks whether the response matches an expected validator.
    ///
    /// A [`ResourceValidator::StrongEtag`] matches only an identical strong
    /// entity tag. A weak tag never matches a strong expectation. A
    /// [`ResourceValidator::LastModified`] matches only an equal validated
    /// `Last-Modified` value; a weak entity tag alongside the matching date is
    /// ignored.
    #[must_use]
    pub fn matches(&self, expected: &ResourceValidator) -> bool {
        match expected {
            ResourceValidator::StrongEtag(expected) => {
                self.strong_etag().is_some_and(|actual| actual == expected)
            }
            ResourceValidator::LastModified(expected) => self
                .last_modified()
                .is_some_and(|actual| actual == expected),
        }
    }
}

/// Metadata learned from a probe response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProbeClassification {
    /// A `200 OK` response that must be downloaded as one stream.
    SingleStream {
        /// Total representation length declared by `Content-Length`, if any.
        total_len: Option<u64>,
        /// Validators returned by the server.
        validators: ResourceValidators,
    },
    /// A `206 Partial Content` response proving byte-range support.
    Range {
        /// Total representation length from a known `Content-Range`.
        total_len: u64,
        /// Bytes covered by this probe response.
        range: ByteRange,
        /// Validators returned by the server.
        validators: ResourceValidators,
    },
    /// A `416 Range Not Satisfiable` response with `Content-Range: bytes */total`.
    Unsatisfied {
        /// Total representation length, including zero for an empty resource.
        total_len: u64,
        /// Validators returned by the server.
        validators: ResourceValidators,
    },
}

/// Classifies a probe response and validates its metadata.
///
/// Classification rules:
///
/// - `200 OK` is a single-stream resource with optional `Content-Length`.
/// - `206 Partial Content` requires a satisfiable `Content-Range` with a known
///   total length. If `Content-Length` is present, it must equal the range
///   length.
/// - `416 Range Not Satisfiable` requires `Content-Range: bytes */total`,
///   including `bytes */0`. `Content-Length` describes the error body and is
///   validated syntactically but not compared with the resource length.
/// - any other status is a conflict.
///
/// `Content-Encoding` must be identity-only, and malformed `Accept-Ranges`,
/// validator, length, or range fields are rejected. A weak-only `ETag` is
/// returned in the validators but does not produce an `If-Range` value.
///
/// # Errors
///
/// Returns sanitized [`DownloadErrorKind::Validation`],
/// [`DownloadErrorKind::Integrity`], or [`DownloadErrorKind::Conflict`]
/// values according to the classification failure.
pub fn classify_probe_response(
    status: StatusCode,
    headers: &HeaderMap,
) -> Result<ProbeClassification, DownloadError> {
    if status != StatusCode::OK
        && status != StatusCode::PARTIAL_CONTENT
        && status != StatusCode::RANGE_NOT_SATISFIABLE
    {
        return Err(conflict("unexpected_probe_status"));
    }

    validate_identity_content_encoding(headers)?;
    let _ = parse_accept_ranges(headers)?;
    let validators = ResourceValidators::from_headers(headers)?;
    let content_length = parse_content_length(headers)?;

    match status {
        StatusCode::OK => Ok(ProbeClassification::SingleStream {
            total_len: content_length,
            validators,
        }),
        StatusCode::PARTIAL_CONTENT => {
            let content_range = required_content_range(headers)?;
            match content_range {
                ContentRange::Bytes {
                    start,
                    end,
                    complete_length: Some(total_len),
                } => {
                    let range = checked_byte_range(start, end)?;
                    if content_length.is_some_and(|length| length != range.length()) {
                        return Err(integrity("content_length_mismatch"));
                    }
                    Ok(ProbeClassification::Range {
                        total_len,
                        range,
                        validators,
                    })
                }
                ContentRange::Bytes {
                    complete_length: None,
                    ..
                } => Err(validation("unknown_range_total")),
                ContentRange::Unsatisfied { .. } => Err(validation("unsatisfied_content_range")),
            }
        }
        StatusCode::RANGE_NOT_SATISFIABLE => match required_content_range(headers)? {
            ContentRange::Unsatisfied { complete_length } => Ok(ProbeClassification::Unsatisfied {
                total_len: complete_length,
                validators,
            }),
            ContentRange::Bytes { .. } => Err(validation("expected_unsatisfied_content_range")),
        },
        _ => Err(conflict("unexpected_probe_status")),
    }
}

/// Metadata validated for one partial-content response.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ValidatedPartialResponse {
    total_len: Option<u64>,
    content_length: Option<u64>,
    validators: ResourceValidators,
}

impl ValidatedPartialResponse {
    /// Returns the known total representation length.
    ///
    /// This is `None` only when the plan did not know the total and the
    /// response reported `Content-Range: bytes start-end/*`.
    #[must_use]
    #[cfg(test)]
    pub const fn total_len(&self) -> Option<u64> {
        self.total_len
    }

    /// Returns the declared response body length, when present.
    #[must_use]
    #[cfg(test)]
    pub const fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    /// Returns the validators from the partial response.
    #[must_use]
    #[cfg(test)]
    pub fn validators(&self) -> &ResourceValidators {
        &self.validators
    }
}

/// Validates one `206 Partial Content` response against a planned byte range.
///
/// The response must have status `206`, identity-only `Content-Encoding`, a
/// syntactically valid `Content-Length` when present, and a satisfiable
/// `Content-Range` whose inclusive start and end exactly match `requested`.
/// When `Content-Length` is present, it must equal `requested.length()`.
///
/// Total-length rules:
///
/// - If `expected_total_len` is `Some(total)`, `Content-Range` must report the
///   same known total. `bytes start-end/*` and a different total are conflicts.
/// - If `expected_total_len` is `None`, either a known total or `*` is
///   accepted. A known total is preserved in the returned value; `*` leaves
///   it unknown.
///
/// Validator rules:
///
/// - `expected_validator` must match the response. A strong ETag expectation
///   requires an equal strong ETag; a weak response ETag never matches it.
/// - A `Last-Modified` expectation requires an equal validated date. A weak
///   ETag in the response is ignored for this comparison.
///
/// A `200 OK` response is a conflict because the server did not honor the
/// range. `416 Range Not Satisfiable` is also a conflict. Other statuses are
/// conflicts as well.
///
/// # Errors
///
/// Returns sanitized [`DownloadErrorKind::Validation`],
/// [`DownloadErrorKind::Integrity`], or [`DownloadErrorKind::Conflict`]
/// values for malformed metadata, range/length mismatches, total-length
/// changes, validator mismatches, or an unexpected status.
pub fn validate_partial_response(
    status: StatusCode,
    headers: &HeaderMap,
    requested: ByteRange,
    expected_total_len: Option<u64>,
    expected_validator: &ResourceValidator,
) -> Result<ValidatedPartialResponse, DownloadError> {
    match status {
        StatusCode::PARTIAL_CONTENT => {}
        StatusCode::OK => return Err(conflict("range_not_honored")),
        StatusCode::RANGE_NOT_SATISFIABLE => return Err(conflict("range_not_satisfiable")),
        _ => return Err(conflict("unexpected_partial_status")),
    }

    validate_identity_content_encoding(headers)?;
    let content_length = parse_content_length(headers)?;
    let validators = ResourceValidators::from_headers(headers)?;

    let content_range = required_content_range(headers)?;
    let total_len = match content_range {
        ContentRange::Bytes {
            start,
            end,
            complete_length,
        } => {
            if start != requested.offset() || end != requested.inclusive_end() {
                return Err(integrity("content_range_mismatch"));
            }
            if content_length.is_some_and(|length| length != requested.length()) {
                return Err(integrity("content_length_mismatch"));
            }

            match (expected_total_len, complete_length) {
                (Some(expected), Some(actual)) if expected != actual => {
                    return Err(conflict("total_length_mismatch"));
                }
                (Some(_), None) => return Err(conflict("total_length_unknown")),
                (_, Some(actual)) => Some(actual),
                (None, None) => None,
            }
        }
        ContentRange::Unsatisfied { .. } => {
            return Err(integrity("unsatisfied_partial_range"));
        }
    };

    if !validators.matches(expected_validator) {
        return Err(conflict("validator_mismatch"));
    }

    Ok(ValidatedPartialResponse {
        total_len,
        content_length,
        validators,
    })
}

fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
    duplicate_code: &'static str,
) -> Result<Option<&'a HeaderValue>, DownloadError> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(validation(duplicate_code));
    }
    Ok(Some(first))
}

fn required_content_range(headers: &HeaderMap) -> Result<ContentRange, DownloadError> {
    let Some(value) = single_header(headers, &CONTENT_RANGE, "duplicate_content_range")? else {
        return Err(validation("missing_content_range"));
    };
    let text =
        std::str::from_utf8(value.as_bytes()).map_err(|_| validation("invalid_content_range"))?;
    parse_content_range(text).map_err(|_| validation("invalid_content_range"))
}

fn checked_byte_range(start: u64, end: u64) -> Result<ByteRange, DownloadError> {
    let length = end
        .checked_sub(start)
        .and_then(|difference| difference.checked_add(1))
        .ok_or_else(|| validation("invalid_content_range"))?;
    ByteRange::new(start, length).map_err(|_| validation("invalid_content_range"))
}

fn parse_content_length_digits(token: &[u8]) -> Result<u64, DownloadError> {
    let mut value = 0_u64;
    for &byte in token {
        let digit = u64::from(byte - b'0');
        value = value
            .checked_mul(10)
            .and_then(|value| value.checked_add(digit))
            .ok_or_else(|| validation("content_length_overflow"))?;
    }
    Ok(value)
}

fn is_etagc(byte: u8) -> bool {
    byte == 0x21 || (0x23..=0x7e).contains(&byte) || byte >= 0x80
}

fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn trim_ows(value: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = value.len();
    while start < end && matches!(value[start], b' ' | b'\t') {
        start += 1;
    }
    while end > start && matches!(value[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    &value[start..end]
}

const fn validation(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, reason_code)
}

const fn integrity(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Integrity, reason_code)
}

const fn conflict(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Conflict, reason_code)
}

const fn input(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Input, reason_code)
}

const fn internal(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Internal, reason_code)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";

    fn hv(value: &str) -> HeaderValue {
        HeaderValue::from_str(value).unwrap()
    }

    fn headers(entries: &[(HeaderName, HeaderValue)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in entries {
            map.append(name.clone(), value.clone());
        }
        map
    }

    fn assert_err<T>(result: Result<T, DownloadError>, kind: DownloadErrorKind, code: &str) {
        let Err(error) = result else {
            panic!("expected an error");
        };
        assert_eq!(error.kind(), kind);
        assert_eq!(error.reason_code(), code);
    }

    fn strong_v1() -> ResourceValidator {
        ResourceValidator::StrongEtag(ETag::strong(b"v1").unwrap())
    }

    fn last_modified_validator() -> ResourceValidator {
        ResourceValidator::LastModified(HttpDate::parse(VALID_DATE.as_bytes()).unwrap())
    }

    fn requested_range() -> ByteRange {
        ByteRange::new(100, 100).unwrap()
    }

    fn valid_partial_headers() -> HeaderMap {
        headers(&[
            (CONTENT_RANGE, hv("bytes 100-199/1000")),
            (CONTENT_LENGTH, hv("100")),
            (ETAG, hv("\"v1\"")),
        ])
    }

    #[test]
    fn parses_and_formats_strong_and_weak_etags() {
        let strong = ETag::parse(b"\"abc\"").unwrap();
        assert!(strong.is_strong());
        assert!(!strong.is_weak());
        assert_eq!(strong.as_bytes(), b"\"abc\"");
        assert_eq!(strong.opaque_tag(), b"abc");
        assert_eq!(strong.to_header_value().as_bytes(), b"\"abc\"");

        let weak = ETag::parse(b"W/\"abc\"").unwrap();
        assert!(weak.is_weak());
        assert!(!weak.is_strong());
        assert_eq!(weak.opaque_tag(), b"abc");
        assert_eq!(weak.to_header_value().as_bytes(), b"W/\"abc\"");

        assert_eq!(
            ETag::strong(b"abc").unwrap().to_header_value().as_bytes(),
            b"\"abc\""
        );
        assert_eq!(
            ETag::weak(b"abc").unwrap().to_header_value().as_bytes(),
            b"W/\"abc\""
        );
        assert_ne!(strong, weak);
    }

    #[test]
    fn etag_accepts_empty_and_rfc_9110_opaque_bytes() {
        assert_eq!(ETag::parse(b"\"\"").unwrap().opaque_tag(), b"");
        assert_eq!(ETag::parse(b"W/\"\"").unwrap().opaque_tag(), b"");
        assert_eq!(ETag::strong(b"").unwrap().as_bytes(), b"\"\"");
        assert_eq!(ETag::weak(b"").unwrap().as_bytes(), b"W/\"\"");

        let special = b"!\\~!#$%&'()*+,-./:;<=>?@[]^_`{|}";
        let tag = ETag::strong(special).unwrap();
        assert_eq!(tag.opaque_tag(), special);

        let raw = HeaderValue::from_bytes(b"W/\"\x80a\"").unwrap();
        let obs_text = ETag::parse(raw.as_bytes()).unwrap();
        assert!(obs_text.is_weak());
        assert_eq!(obs_text.opaque_tag(), b"\x80a");
        assert_eq!(obs_text.to_header_value(), raw);
    }

    #[test]
    fn rejects_malformed_etags_without_echoing_input() {
        for value in [
            &b""[..],
            &b"abc"[..],
            &b"\""[..],
            &b"W/\""[..],
            &b"w/\"a\""[..],
            &b"W/ \"a\""[..],
            &b" \"a\""[..],
            &b"\"a\" "[..],
            &b"\"a b\""[..],
            &b"\"a\"b\""[..],
            &b"\"a\x7fb\""[..],
            &b"\"a\tb\""[..],
        ] {
            assert_err(
                ETag::parse(value),
                DownloadErrorKind::Validation,
                "invalid_etag",
            );
        }

        let error = ETag::parse(b"\"secret token value\"").unwrap_err();
        assert!(!error.to_string().contains("secret"));
        assert!(!error.to_string().contains("token"));
    }

    #[test]
    fn etag_constructors_reject_non_etagc_bytes() {
        for opaque in [&b"a b"[..], &b"a\"b"[..], &b"a\x7fb"[..]] {
            assert_err(
                ETag::strong(opaque),
                DownloadErrorKind::Input,
                "invalid_etag",
            );
            assert_err(ETag::weak(opaque), DownloadErrorKind::Input, "invalid_etag");
        }
    }

    #[test]
    fn parses_canonical_imf_fixdate_and_formats_it_unchanged() {
        let date = HttpDate::parse(VALID_DATE.as_bytes()).unwrap();
        assert_eq!(date.as_bytes(), VALID_DATE.as_bytes());
        assert_eq!(date.to_header_value().as_bytes(), VALID_DATE.as_bytes());

        let parsed = parse_last_modified_header(&headers(&[(LAST_MODIFIED, hv(VALID_DATE))]))
            .unwrap()
            .unwrap();
        assert_eq!(parsed, date);
    }

    #[test]
    fn rejects_invalid_last_modified_values() {
        for value in [
            "784111777",
            "Mon, 06 Nov 1994 08:49:37 GMT",
            "Sun, 31 Apr 2024 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            " Sun, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT ",
        ] {
            assert_err(
                parse_last_modified_header(&headers(&[(LAST_MODIFIED, hv(value))])),
                DownloadErrorKind::Validation,
                "invalid_http_date",
            );
        }

        let non_ascii = headers(&[(
            LAST_MODIFIED,
            HeaderValue::from_bytes(b"S\xfcn, 06 Nov 1994 08:49:37 GMT").unwrap(),
        )]);
        assert_err(
            parse_last_modified_header(&non_ascii),
            DownloadErrorKind::Validation,
            "invalid_http_date",
        );

        let error = parse_last_modified_header(&headers(&[(
            LAST_MODIFIED,
            hv("Sun, 06 Nov 1994 08:49:37 SECRET"),
        )]))
        .unwrap_err();
        assert!(!error.to_string().contains("SECRET"));
    }

    #[test]
    fn rejects_duplicate_validator_fields() {
        assert_err(
            parse_etag_header(&headers(&[(ETAG, hv("\"v1\"")), (ETAG, hv("\"v1\""))])),
            DownloadErrorKind::Validation,
            "duplicate_etag",
        );
        assert_err(
            parse_last_modified_header(&headers(&[
                (LAST_MODIFIED, hv(VALID_DATE)),
                (LAST_MODIFIED, hv(VALID_DATE)),
            ])),
            DownloadErrorKind::Validation,
            "duplicate_last_modified",
        );
    }

    #[test]
    fn parses_accept_ranges_variants_and_tokens() {
        assert_eq!(parse_accept_ranges(&HeaderMap::new()).unwrap(), None);
        assert_eq!(
            parse_accept_ranges(&headers(&[(ACCEPT_RANGES, hv("bytes"))])).unwrap(),
            Some(AcceptRanges::Bytes)
        );
        assert_eq!(
            parse_accept_ranges(&headers(&[(ACCEPT_RANGES, hv(" BYTES "))])).unwrap(),
            Some(AcceptRanges::Bytes)
        );
        assert_eq!(
            parse_accept_ranges(&headers(&[(ACCEPT_RANGES, hv("none"))])).unwrap(),
            Some(AcceptRanges::None)
        );
        assert_eq!(
            parse_accept_ranges(&headers(&[(ACCEPT_RANGES, hv("widgets"))])).unwrap(),
            Some(AcceptRanges::Other)
        );
        assert_eq!(
            parse_accept_ranges(&headers(&[(ACCEPT_RANGES, hv("widgets, bytes"))])).unwrap(),
            Some(AcceptRanges::Bytes)
        );
        assert_eq!(
            parse_accept_ranges(&headers(&[
                (ACCEPT_RANGES, hv("widgets")),
                (ACCEPT_RANGES, hv("bytes")),
            ]))
            .unwrap(),
            Some(AcceptRanges::Bytes)
        );
    }

    #[test]
    fn rejects_malformed_accept_ranges() {
        for value in ["", "bytes/", "none, bytes", "bytes, none", "none, none"] {
            assert_err(
                parse_accept_ranges(&headers(&[(ACCEPT_RANGES, hv(value))])),
                DownloadErrorKind::Validation,
                "invalid_accept_ranges",
            );
        }

        assert_err(
            parse_accept_ranges(&headers(&[
                (ACCEPT_RANGES, hv("none")),
                (ACCEPT_RANGES, hv("widgets")),
            ])),
            DownloadErrorKind::Validation,
            "invalid_accept_ranges",
        );
    }

    #[test]
    fn parses_optional_and_boundary_content_lengths() {
        assert_eq!(parse_content_length(&HeaderMap::new()).unwrap(), None);
        assert_eq!(
            parse_content_length(&headers(&[(CONTENT_LENGTH, hv("0"))])).unwrap(),
            Some(0)
        );

        let maximum = headers(&[(CONTENT_LENGTH, hv(&u64::MAX.to_string()))]);
        assert_eq!(parse_content_length(&maximum).unwrap(), Some(u64::MAX));

        let spaced = headers(&[(CONTENT_LENGTH, HeaderValue::from_bytes(b" 42 ").unwrap())]);
        assert_eq!(parse_content_length(&spaced).unwrap(), Some(42));
    }

    #[test]
    fn rejects_duplicate_conflicting_and_invalid_content_lengths() {
        assert_err(
            parse_content_length(&headers(&[
                (CONTENT_LENGTH, hv("7")),
                (CONTENT_LENGTH, hv("7")),
            ])),
            DownloadErrorKind::Validation,
            "duplicate_content_length",
        );
        assert_err(
            parse_content_length(&headers(&[
                (CONTENT_LENGTH, hv("7")),
                (CONTENT_LENGTH, hv("8")),
            ])),
            DownloadErrorKind::Validation,
            "conflicting_content_length",
        );
        assert_err(
            parse_content_length(&headers(&[(CONTENT_LENGTH, hv("7, 7"))])),
            DownloadErrorKind::Validation,
            "duplicate_content_length",
        );
        assert_err(
            parse_content_length(&headers(&[(CONTENT_LENGTH, hv("7, 8"))])),
            DownloadErrorKind::Validation,
            "conflicting_content_length",
        );

        for value in ["", "-1", "+1", "1 2", "1,", "1.0", "18446744073709551616"] {
            let expected = if value == "18446744073709551616" {
                "content_length_overflow"
            } else {
                "invalid_content_length"
            };
            assert_err(
                parse_content_length(&headers(&[(CONTENT_LENGTH, hv(value))])),
                DownloadErrorKind::Validation,
                expected,
            );
        }

        let non_ascii = headers(&[(CONTENT_LENGTH, HeaderValue::from_bytes(b"1\x80").unwrap())]);
        assert_err(
            parse_content_length(&non_ascii),
            DownloadErrorKind::Validation,
            "invalid_content_length",
        );
    }

    #[test]
    fn accepts_absent_and_identity_only_content_encodings() {
        assert_eq!(
            validate_identity_content_encoding(&HeaderMap::new()),
            Ok(())
        );
        for value in ["identity", "IDENTITY", " identity , identity "] {
            assert_eq!(
                validate_identity_content_encoding(&headers(&[(CONTENT_ENCODING, hv(value))])),
                Ok(())
            );
        }
        assert_eq!(
            validate_identity_content_encoding(&headers(&[
                (CONTENT_ENCODING, hv("identity")),
                (CONTENT_ENCODING, hv("identity")),
            ])),
            Ok(())
        );
    }

    #[test]
    fn rejects_non_identity_and_malformed_content_encodings() {
        for value in ["gzip", "br", "zstd", "identity, gzip", "gzip, identity"] {
            assert_err(
                validate_identity_content_encoding(&headers(&[(CONTENT_ENCODING, hv(value))])),
                DownloadErrorKind::Validation,
                "unsupported_content_encoding",
            );
        }
        assert_err(
            validate_identity_content_encoding(&headers(&[
                (CONTENT_ENCODING, hv("identity")),
                (CONTENT_ENCODING, hv("br")),
            ])),
            DownloadErrorKind::Validation,
            "unsupported_content_encoding",
        );

        for value in [
            "",
            "identity,",
            ",identity",
            "identity,,identity",
            "iden tity",
        ] {
            assert_err(
                validate_identity_content_encoding(&headers(&[(CONTENT_ENCODING, hv(value))])),
                DownloadErrorKind::Validation,
                "invalid_content_encoding",
            );
        }

        let non_ascii = headers(&[(
            CONTENT_ENCODING,
            HeaderValue::from_bytes(b"identity\x80").unwrap(),
        )]);
        assert_err(
            validate_identity_content_encoding(&non_ascii),
            DownloadErrorKind::Validation,
            "invalid_content_encoding",
        );
    }
    #[test]
    fn builds_checked_range_headers() {
        assert_eq!(range_header_value(0, 1).unwrap().as_bytes(), b"bytes=0-0");
        assert_eq!(
            range_header_value(10, 5).unwrap().as_bytes(),
            b"bytes=10-14"
        );
        assert_eq!(
            range_header_value(0, u64::MAX).unwrap().as_bytes(),
            b"bytes=0-18446744073709551614"
        );
        assert_eq!(
            range_header_value(u64::MAX - 1, 1).unwrap().as_bytes(),
            b"bytes=18446744073709551614-18446744073709551614"
        );

        let range = ByteRange::new(100, 50).unwrap();
        assert_eq!(range.offset(), 100);
        assert_eq!(range.length(), 50);
        assert_eq!(range.end_exclusive(), 150);
        assert_eq!(range.inclusive_end(), 149);
        assert_eq!(
            range.to_header_value().unwrap().as_bytes(),
            b"bytes=100-149"
        );
    }

    #[test]
    fn rejects_empty_and_overflowing_ranges() {
        assert_err(
            range_header_value(0, 0),
            DownloadErrorKind::Input,
            "zero_length_range",
        );
        assert_err(
            range_header_value(u64::MAX, 1),
            DownloadErrorKind::Input,
            "range_overflow",
        );
        assert_err(
            range_header_value(1, u64::MAX),
            DownloadErrorKind::Input,
            "range_overflow",
        );
    }

    #[test]
    fn selects_strong_etag_over_last_modified() {
        let headers = headers(&[(ETAG, hv("\"v1\"")), (LAST_MODIFIED, hv(VALID_DATE))]);
        let validators = ResourceValidators::from_headers(&headers).unwrap();

        assert_eq!(validators.selected_validator(), Some(strong_v1()));
        assert_eq!(validators.if_range_value().unwrap().as_bytes(), b"\"v1\"");
        assert!(validators.matches(&strong_v1()));
    }

    #[test]
    fn weak_etag_is_never_used_for_if_range() {
        let weak_only =
            ResourceValidators::from_headers(&headers(&[(ETAG, hv("W/\"v1\""))])).unwrap();
        assert!(weak_only.etag().unwrap().is_weak());
        assert!(weak_only.strong_etag().is_none());
        assert_eq!(weak_only.selected_validator(), None);
        assert_eq!(weak_only.if_range_value(), None);
        assert!(!weak_only.matches(&strong_v1()));

        let with_date = ResourceValidators::from_headers(&headers(&[
            (ETAG, hv("W/\"v1\"")),
            (LAST_MODIFIED, hv(VALID_DATE)),
        ]))
        .unwrap();
        assert_eq!(
            with_date.selected_validator(),
            Some(last_modified_validator())
        );
        assert_eq!(
            with_date.if_range_value().unwrap().as_bytes(),
            VALID_DATE.as_bytes()
        );
        assert!(with_date.matches(&last_modified_validator()));
        assert!(!with_date.matches(&strong_v1()));
    }

    #[test]
    fn rejects_malformed_validators_even_when_another_is_usable() {
        assert_err(
            ResourceValidators::from_headers(&headers(&[
                (ETAG, hv("\"v1\"")),
                (LAST_MODIFIED, hv("not a date")),
            ])),
            DownloadErrorKind::Validation,
            "invalid_http_date",
        );
        assert_err(
            ResourceValidators::from_headers(&headers(&[
                (ETAG, hv("not an etag")),
                (LAST_MODIFIED, hv(VALID_DATE)),
            ])),
            DownloadErrorKind::Validation,
            "invalid_etag",
        );
    }

    #[test]
    fn matches_only_the_expected_validator_form() {
        let strong = ResourceValidators::from_headers(&headers(&[
            (ETAG, hv("\"v1\"")),
            (LAST_MODIFIED, hv(VALID_DATE)),
        ]))
        .unwrap();
        assert!(strong.matches(&strong_v1()));
        assert!(strong.matches(&last_modified_validator()));

        let date_only =
            ResourceValidators::from_headers(&headers(&[(LAST_MODIFIED, hv(VALID_DATE))])).unwrap();
        assert!(date_only.matches(&last_modified_validator()));
        assert!(!date_only.matches(&strong_v1()));
    }
    #[test]
    fn validates_a_known_total_partial_response() {
        let headers = valid_partial_headers();
        let result = validate_partial_response(
            StatusCode::PARTIAL_CONTENT,
            &headers,
            requested_range(),
            Some(1000),
            &strong_v1(),
        )
        .unwrap();

        assert_eq!(result.total_len(), Some(1000));
        assert_eq!(result.content_length(), Some(100));
        assert!(result.validators().matches(&strong_v1()));
    }

    #[test]
    fn accepts_missing_content_length_when_range_is_exact() {
        let headers = headers(&[
            (CONTENT_RANGE, hv("bytes 100-199/1000")),
            (ETAG, hv("\"v1\"")),
        ]);
        let result = validate_partial_response(
            StatusCode::PARTIAL_CONTENT,
            &headers,
            requested_range(),
            Some(1000),
            &strong_v1(),
        )
        .unwrap();

        assert_eq!(result.content_length(), None);
    }

    #[test]
    fn unknown_plan_total_accepts_either_star_or_discovered_total() {
        let unknown_headers = headers(&[
            (CONTENT_RANGE, hv("bytes 100-199/*")),
            (CONTENT_LENGTH, hv("100")),
            (ETAG, hv("\"v1\"")),
        ]);
        let unknown = validate_partial_response(
            StatusCode::PARTIAL_CONTENT,
            &unknown_headers,
            requested_range(),
            None,
            &strong_v1(),
        )
        .unwrap();
        assert_eq!(unknown.total_len(), None);

        let known = validate_partial_response(
            StatusCode::PARTIAL_CONTENT,
            &valid_partial_headers(),
            requested_range(),
            None,
            &strong_v1(),
        )
        .unwrap();
        assert_eq!(known.total_len(), Some(1000));
    }

    #[test]
    fn rejects_total_length_mismatch_and_unknown_total_when_plan_is_known() {
        assert_err(
            validate_partial_response(
                StatusCode::PARTIAL_CONTENT,
                &valid_partial_headers(),
                requested_range(),
                Some(999),
                &strong_v1(),
            ),
            DownloadErrorKind::Conflict,
            "total_length_mismatch",
        );

        let unknown_headers = headers(&[
            (CONTENT_RANGE, hv("bytes 100-199/*")),
            (CONTENT_LENGTH, hv("100")),
            (ETAG, hv("\"v1\"")),
        ]);
        assert_err(
            validate_partial_response(
                StatusCode::PARTIAL_CONTENT,
                &unknown_headers,
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Conflict,
            "total_length_unknown",
        );
    }

    #[test]
    fn rejects_range_and_content_length_mismatches() {
        let start_mismatch = headers(&[
            (CONTENT_RANGE, hv("bytes 101-200/1000")),
            (CONTENT_LENGTH, hv("100")),
            (ETAG, hv("\"v1\"")),
        ]);
        assert_err(
            validate_partial_response(
                StatusCode::PARTIAL_CONTENT,
                &start_mismatch,
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Integrity,
            "content_range_mismatch",
        );

        let end_mismatch = headers(&[
            (CONTENT_RANGE, hv("bytes 100-198/1000")),
            (CONTENT_LENGTH, hv("99")),
            (ETAG, hv("\"v1\"")),
        ]);
        assert_err(
            validate_partial_response(
                StatusCode::PARTIAL_CONTENT,
                &end_mismatch,
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Integrity,
            "content_range_mismatch",
        );

        let length_mismatch = headers(&[
            (CONTENT_RANGE, hv("bytes 100-199/1000")),
            (CONTENT_LENGTH, hv("99")),
            (ETAG, hv("\"v1\"")),
        ]);
        assert_err(
            validate_partial_response(
                StatusCode::PARTIAL_CONTENT,
                &length_mismatch,
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Integrity,
            "content_length_mismatch",
        );
    }

    #[test]
    fn rejects_missing_invalid_duplicate_and_unsatisfied_partial_content_ranges() {
        let missing = headers(&[(ETAG, hv("\"v1\""))]);
        assert_err(
            validate_partial_response(
                StatusCode::PARTIAL_CONTENT,
                &missing,
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Validation,
            "missing_content_range",
        );

        let invalid = headers(&[(CONTENT_RANGE, hv("bytes 100-199")), (ETAG, hv("\"v1\""))]);
        assert_err(
            validate_partial_response(
                StatusCode::PARTIAL_CONTENT,
                &invalid,
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Validation,
            "invalid_content_range",
        );

        let duplicate = headers(&[
            (CONTENT_RANGE, hv("bytes 100-199/1000")),
            (CONTENT_RANGE, hv("bytes 100-199/1000")),
            (ETAG, hv("\"v1\"")),
        ]);
        assert_err(
            validate_partial_response(
                StatusCode::PARTIAL_CONTENT,
                &duplicate,
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Validation,
            "duplicate_content_range",
        );

        let unsatisfied = headers(&[(CONTENT_RANGE, hv("bytes */1000")), (ETAG, hv("\"v1\""))]);
        assert_err(
            validate_partial_response(
                StatusCode::PARTIAL_CONTENT,
                &unsatisfied,
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Integrity,
            "unsatisfied_partial_range",
        );
    }
    #[test]
    fn validates_strong_and_last_modified_response_validators() {
        let mismatch = headers(&[
            (CONTENT_RANGE, hv("bytes 100-199/1000")),
            (CONTENT_LENGTH, hv("100")),
            (ETAG, hv("\"v2\"")),
        ]);
        assert_err(
            validate_partial_response(
                StatusCode::PARTIAL_CONTENT,
                &mismatch,
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Conflict,
            "validator_mismatch",
        );

        let weak_same_opaque = headers(&[
            (CONTENT_RANGE, hv("bytes 100-199/1000")),
            (CONTENT_LENGTH, hv("100")),
            (ETAG, hv("W/\"v1\"")),
        ]);
        assert_err(
            validate_partial_response(
                StatusCode::PARTIAL_CONTENT,
                &weak_same_opaque,
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Conflict,
            "validator_mismatch",
        );

        let date_and_weak = headers(&[
            (CONTENT_RANGE, hv("bytes 100-199/1000")),
            (CONTENT_LENGTH, hv("100")),
            (ETAG, hv("W/\"v1\"")),
            (LAST_MODIFIED, hv(VALID_DATE)),
        ]);
        let accepted = validate_partial_response(
            StatusCode::PARTIAL_CONTENT,
            &date_and_weak,
            requested_range(),
            Some(1000),
            &last_modified_validator(),
        )
        .unwrap();
        assert!(accepted.validators().matches(&last_modified_validator()));

        let date_mismatch = headers(&[
            (CONTENT_RANGE, hv("bytes 100-199/1000")),
            (CONTENT_LENGTH, hv("100")),
            (LAST_MODIFIED, hv("Mon, 07 Nov 1994 08:49:37 GMT")),
        ]);
        assert_err(
            validate_partial_response(
                StatusCode::PARTIAL_CONTENT,
                &date_mismatch,
                requested_range(),
                Some(1000),
                &last_modified_validator(),
            ),
            DownloadErrorKind::Conflict,
            "validator_mismatch",
        );
    }

    #[test]
    fn rejects_wrong_status_and_non_identity_encoding_for_partials() {
        assert_err(
            validate_partial_response(
                StatusCode::OK,
                &valid_partial_headers(),
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Conflict,
            "range_not_honored",
        );
        assert_err(
            validate_partial_response(
                StatusCode::RANGE_NOT_SATISFIABLE,
                &valid_partial_headers(),
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Conflict,
            "range_not_satisfiable",
        );
        assert_err(
            validate_partial_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &valid_partial_headers(),
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Conflict,
            "unexpected_partial_status",
        );

        let encoded = headers(&[
            (CONTENT_RANGE, hv("bytes 100-199/1000")),
            (CONTENT_LENGTH, hv("100")),
            (CONTENT_ENCODING, hv("gzip")),
            (ETAG, hv("\"v1\"")),
        ]);
        assert_err(
            validate_partial_response(
                StatusCode::PARTIAL_CONTENT,
                &encoded,
                requested_range(),
                Some(1000),
                &strong_v1(),
            ),
            DownloadErrorKind::Validation,
            "unsupported_content_encoding",
        );
    }

    #[test]
    fn classifies_single_stream_probe_responses() {
        let empty = classify_probe_response(StatusCode::OK, &HeaderMap::new()).unwrap();
        assert_eq!(
            empty,
            ProbeClassification::SingleStream {
                total_len: None,
                validators: ResourceValidators::from_headers(&HeaderMap::new()).unwrap(),
            }
        );

        let with_length = headers(&[(CONTENT_LENGTH, hv("0")), (ETAG, hv("\"v1\""))]);
        let classified = classify_probe_response(StatusCode::OK, &with_length).unwrap();
        let ProbeClassification::SingleStream {
            total_len,
            validators,
        } = classified
        else {
            panic!("expected a single-stream classification");
        };
        assert_eq!(total_len, Some(0));
        assert_eq!(validators.if_range_value().unwrap().as_bytes(), b"\"v1\"");

        let weak = headers(&[(ETAG, hv("W/\"v1\""))]);
        let ProbeClassification::SingleStream { validators, .. } =
            classify_probe_response(StatusCode::OK, &weak).unwrap()
        else {
            panic!("expected a single-stream classification");
        };
        assert_eq!(validators.if_range_value(), None);
    }

    #[test]
    fn rejects_invalid_metadata_on_single_stream_probes() {
        let encoded = headers(&[(CONTENT_ENCODING, hv("gzip"))]);
        assert_err(
            classify_probe_response(StatusCode::OK, &encoded),
            DownloadErrorKind::Validation,
            "unsupported_content_encoding",
        );

        let duplicate_length = headers(&[(CONTENT_LENGTH, hv("1")), (CONTENT_LENGTH, hv("1"))]);
        assert_err(
            classify_probe_response(StatusCode::OK, &duplicate_length),
            DownloadErrorKind::Validation,
            "duplicate_content_length",
        );

        let ranges = headers(&[(ACCEPT_RANGES, hv("none, bytes"))]);
        assert_err(
            classify_probe_response(StatusCode::OK, &ranges),
            DownloadErrorKind::Validation,
            "invalid_accept_ranges",
        );
    }
    #[test]
    fn classifies_range_probe_responses_with_known_total() {
        let headers = headers(&[
            (CONTENT_RANGE, hv("bytes 10-19/100")),
            (CONTENT_LENGTH, hv("10")),
            (ETAG, hv("\"v1\"")),
        ]);
        let classified = classify_probe_response(StatusCode::PARTIAL_CONTENT, &headers).unwrap();
        let ProbeClassification::Range {
            total_len,
            range,
            validators,
        } = classified
        else {
            panic!("expected a range classification");
        };
        assert_eq!(total_len, 100);
        assert_eq!(range, ByteRange::new(10, 10).unwrap());
        assert_eq!(validators.if_range_value().unwrap().as_bytes(), b"\"v1\"");
    }

    #[test]
    fn rejects_incomplete_or_inconsistent_range_probe_responses() {
        let unknown_total = headers(&[
            (CONTENT_RANGE, hv("bytes 0-0/*")),
            (CONTENT_LENGTH, hv("1")),
        ]);
        assert_err(
            classify_probe_response(StatusCode::PARTIAL_CONTENT, &unknown_total),
            DownloadErrorKind::Validation,
            "unknown_range_total",
        );

        let unsatisfied = headers(&[(CONTENT_RANGE, hv("bytes */100"))]);
        assert_err(
            classify_probe_response(StatusCode::PARTIAL_CONTENT, &unsatisfied),
            DownloadErrorKind::Validation,
            "unsatisfied_content_range",
        );

        let missing = HeaderMap::new();
        assert_err(
            classify_probe_response(StatusCode::PARTIAL_CONTENT, &missing),
            DownloadErrorKind::Validation,
            "missing_content_range",
        );

        let length_mismatch = headers(&[
            (CONTENT_RANGE, hv("bytes 0-9/100")),
            (CONTENT_LENGTH, hv("9")),
        ]);
        assert_err(
            classify_probe_response(StatusCode::PARTIAL_CONTENT, &length_mismatch),
            DownloadErrorKind::Integrity,
            "content_length_mismatch",
        );

        let invalid = headers(&[(CONTENT_RANGE, hv("bytes 0-9"))]);
        assert_err(
            classify_probe_response(StatusCode::PARTIAL_CONTENT, &invalid),
            DownloadErrorKind::Validation,
            "invalid_content_range",
        );
    }

    #[test]
    fn range_probe_can_report_weak_only_validators_without_if_range() {
        let headers = headers(&[(CONTENT_RANGE, hv("bytes 0-0/1")), (ETAG, hv("W/\"v1\""))]);
        let ProbeClassification::Range { validators, .. } =
            classify_probe_response(StatusCode::PARTIAL_CONTENT, &headers).unwrap()
        else {
            panic!("expected a range classification");
        };
        assert!(validators.etag().unwrap().is_weak());
        assert_eq!(validators.if_range_value(), None);
    }

    #[test]
    fn classifies_unsatisfied_probe_responses_including_zero_length() {
        let zero = headers(&[(CONTENT_RANGE, hv("bytes */0")), (CONTENT_LENGTH, hv("0"))]);
        let classified = classify_probe_response(StatusCode::RANGE_NOT_SATISFIABLE, &zero).unwrap();
        let ProbeClassification::Unsatisfied {
            total_len,
            validators,
        } = classified
        else {
            panic!("expected an unsatisfied classification");
        };
        assert_eq!(total_len, 0);
        assert_eq!(validators.if_range_value(), None);

        let nonzero = headers(&[
            (CONTENT_RANGE, hv("bytes */123")),
            (CONTENT_LENGTH, hv("50")),
            (ETAG, hv("\"v1\"")),
        ]);
        let ProbeClassification::Unsatisfied { total_len, .. } =
            classify_probe_response(StatusCode::RANGE_NOT_SATISFIABLE, &nonzero).unwrap()
        else {
            panic!("expected an unsatisfied classification");
        };
        assert_eq!(total_len, 123);
    }

    #[test]
    fn rejects_malformed_unsatisfied_probes_and_unexpected_statuses() {
        let satisfiable = headers(&[(CONTENT_RANGE, hv("bytes 0-0/1"))]);
        assert_err(
            classify_probe_response(StatusCode::RANGE_NOT_SATISFIABLE, &satisfiable),
            DownloadErrorKind::Validation,
            "expected_unsatisfied_content_range",
        );

        let missing = HeaderMap::new();
        assert_err(
            classify_probe_response(StatusCode::RANGE_NOT_SATISFIABLE, &missing),
            DownloadErrorKind::Validation,
            "missing_content_range",
        );

        assert_err(
            classify_probe_response(StatusCode::NO_CONTENT, &HeaderMap::new()),
            DownloadErrorKind::Conflict,
            "unexpected_probe_status",
        );
    }

    #[test]
    fn sanitized_errors_do_not_echo_range_values() {
        let secret = "bytes secret-token-value";
        let invalid = headers(&[(CONTENT_RANGE, hv(secret))]);
        let error = classify_probe_response(StatusCode::PARTIAL_CONTENT, &invalid).unwrap_err();

        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "invalid_content_range");
        assert!(!error.to_string().contains("secret"));
        assert!(!error.to_string().contains("bytes"));
    }
}
