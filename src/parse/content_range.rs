//! Parser for the HTTP `Content-Range` field.

use super::{ParseError, ParseErrorKind};

/// A parsed byte `Content-Range` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentRange {
    /// A satisfiable range with inclusive start and end byte positions.
    Bytes {
        /// First byte position, inclusive.
        start: u64,
        /// Last byte position, inclusive.
        end: u64,
        /// Complete representation length, or `None` for an unknown length (`*`).
        complete_length: Option<u64>,
    },
    /// An unsatisfied range response (`bytes */complete-length`).
    Unsatisfied {
        /// Complete representation length.
        complete_length: u64,
    },
}

/// Parses an RFC 9110 byte `Content-Range` value.
///
/// The range unit `bytes` is matched case-insensitively as required for HTTP
/// range units. The value must not contain leading, trailing, or additional
/// whitespace.
pub(crate) fn parse_content_range(value: &str) -> Result<ContentRange, ParseError> {
    let (unit, remainder) = value
        .split_once(' ')
        .ok_or_else(|| error(ParseErrorKind::InvalidContentRangeSyntax))?;

    if unit.is_empty() {
        return Err(error(ParseErrorKind::InvalidContentRangeSyntax));
    }
    if !unit.eq_ignore_ascii_case("bytes") {
        return Err(error(ParseErrorKind::UnsupportedContentRangeUnit));
    }
    if remainder.is_empty() {
        return Err(error(ParseErrorKind::InvalidContentRangeSyntax));
    }

    if let Some(complete_text) = remainder.strip_prefix("*/") {
        let complete_length = parse_u64_digits(complete_text)?;
        return Ok(ContentRange::Unsatisfied { complete_length });
    }

    let (range_text, complete_text) = remainder
        .split_once('/')
        .ok_or_else(|| error(ParseErrorKind::InvalidContentRangeSyntax))?;
    let (start_text, end_text) = range_text
        .split_once('-')
        .ok_or_else(|| error(ParseErrorKind::InvalidContentRangeSyntax))?;

    let start = parse_u64_digits(start_text)?;
    let end = parse_u64_digits(end_text)?;
    let complete_length = if complete_text == "*" {
        None
    } else {
        Some(parse_u64_digits(complete_text)?)
    };

    if start > end {
        return Err(error(ParseErrorKind::ContentRangeStartAfterEnd));
    }
    if complete_length.is_some_and(|length| length <= end) {
        return Err(error(ParseErrorKind::ContentRangeTotalNotGreaterThanEnd));
    }

    Ok(ContentRange::Bytes {
        start,
        end,
        complete_length,
    })
}

fn parse_u64_digits(input: &str) -> Result<u64, ParseError> {
    if input.is_empty() || !input.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(error(ParseErrorKind::InvalidContentRangeSyntax));
    }

    let mut value = 0_u64;
    for byte in input.bytes() {
        let digit = u64::from(byte - b'0');
        value = value
            .checked_mul(10)
            .and_then(|value| value.checked_add(digit))
            .ok_or_else(|| error(ParseErrorKind::ContentRangeNumberOverflow))?;
    }
    Ok(value)
}

const fn error(kind: ParseErrorKind) -> ParseError {
    ParseError::new(kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_kind(input: &str, expected: ParseErrorKind) {
        let error = parse_content_range(input).unwrap_err();
        assert_eq!(error.kind(), expected, "input: {input:?}");
    }

    #[test]
    fn parses_satisfiable_ranges_with_known_length() {
        assert_eq!(
            parse_content_range("bytes 0-0/1").unwrap(),
            ContentRange::Bytes {
                start: 0,
                end: 0,
                complete_length: Some(1),
            }
        );
        assert_eq!(
            parse_content_range("bytes 0-9/100").unwrap(),
            ContentRange::Bytes {
                start: 0,
                end: 9,
                complete_length: Some(100),
            }
        );
        assert_eq!(
            parse_content_range("bytes 5-5/6").unwrap(),
            ContentRange::Bytes {
                start: 5,
                end: 5,
                complete_length: Some(6),
            }
        );
    }

    #[test]
    fn parses_satisfiable_ranges_with_unknown_length() {
        assert_eq!(
            parse_content_range("bytes 0-0/*").unwrap(),
            ContentRange::Bytes {
                start: 0,
                end: 0,
                complete_length: None,
            }
        );
        assert_eq!(
            parse_content_range("bytes 100-199/*").unwrap(),
            ContentRange::Bytes {
                start: 100,
                end: 199,
                complete_length: None,
            }
        );
    }

    #[test]
    fn parses_unsatisfied_ranges() {
        assert_eq!(
            parse_content_range("bytes */0").unwrap(),
            ContentRange::Unsatisfied { complete_length: 0 }
        );
        assert_eq!(
            parse_content_range("bytes */1024").unwrap(),
            ContentRange::Unsatisfied {
                complete_length: 1024
            }
        );
    }

    #[test]
    fn range_unit_is_case_insensitive() {
        assert_eq!(
            parse_content_range("BYTES 0-1/2").unwrap(),
            ContentRange::Bytes {
                start: 0,
                end: 1,
                complete_length: Some(2),
            }
        );
        assert_eq!(
            parse_content_range("ByTeS */2").unwrap(),
            ContentRange::Unsatisfied { complete_length: 2 }
        );
    }

    #[test]
    fn accepts_u64_boundary_values() {
        let max = u64::MAX;
        let range = format!("bytes {max}-{max}/*");
        assert_eq!(
            parse_content_range(&range).unwrap(),
            ContentRange::Bytes {
                start: max,
                end: max,
                complete_length: None,
            }
        );

        let unsatisfied = format!("bytes */{max}");
        assert_eq!(
            parse_content_range(&unsatisfied).unwrap(),
            ContentRange::Unsatisfied {
                complete_length: max,
            }
        );
    }

    #[test]
    fn rejects_wrong_units() {
        for input in ["items 0-1/2", "byte 0-1/2", "bytesx 0-1/2", "chars 0-1/2"] {
            assert_kind(input, ParseErrorKind::UnsupportedContentRangeUnit);
        }
    }

    #[test]
    fn rejects_malformed_syntax_and_extra_tokens() {
        for input in [
            "",
            "bytes",
            "bytes ",
            "bytes 0-1",
            "bytes 0-1/",
            "bytes 0-1/2 extra",
            "bytes 0-1/2/3",
            "bytes  0-1/2",
            "bytes 0-1 /2",
            "bytes 0-1/ 2",
            "bytes 0 -1/2",
            "bytes 0- 1/2",
            "bytes 0--1/2",
            "bytes -1-2/3",
            "bytes +1-2/3",
            "bytes 0x1-2/3",
            "bytes 1.0-2/3",
            "bytes *-1/2",
            "bytes */*",
            "bytes */",
            "bytes */1/2",
            "bytes 0-1/*x",
            " bytes 0-1/2",
            "bytes\t0-1/2",
        ] {
            assert_kind(input, ParseErrorKind::InvalidContentRangeSyntax);
        }
    }

    #[test]
    fn rejects_reversed_and_out_of_bounds_ranges() {
        assert_kind("bytes 2-1/3", ParseErrorKind::ContentRangeStartAfterEnd);
        assert_kind(
            "bytes 0-1/1",
            ParseErrorKind::ContentRangeTotalNotGreaterThanEnd,
        );
        assert_kind(
            "bytes 0-1/0",
            ParseErrorKind::ContentRangeTotalNotGreaterThanEnd,
        );
        assert_kind(
            "bytes 10-20/20",
            ParseErrorKind::ContentRangeTotalNotGreaterThanEnd,
        );
    }

    #[test]
    fn rejects_numeric_overflow() {
        assert_kind(
            "bytes 18446744073709551616-0/*",
            ParseErrorKind::ContentRangeNumberOverflow,
        );
        assert_kind(
            "bytes 0-18446744073709551616/*",
            ParseErrorKind::ContentRangeNumberOverflow,
        );
        assert_kind(
            "bytes 0-1/18446744073709551616",
            ParseErrorKind::ContentRangeNumberOverflow,
        );
        assert_kind(
            "bytes */18446744073709551616",
            ParseErrorKind::ContentRangeNumberOverflow,
        );
    }

    #[test]
    fn rejects_unicode_digits_and_other_non_ascii_input() {
        assert_kind("bytes ٠-1/2", ParseErrorKind::InvalidContentRangeSyntax);
        assert_kind("bytes 0-1/٢", ParseErrorKind::InvalidContentRangeSyntax);
        assert_kind("býtes 0-1/2", ParseErrorKind::UnsupportedContentRangeUnit);
    }
}
