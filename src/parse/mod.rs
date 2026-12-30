//! Parsers for untrusted protocol values used by the download engine.
//!
//! The file-backed callers and optional fuzz adapters share these crate-private
//! implementations. Parsing failures use stable classifications and never echo
//! rejected input.

#![allow(dead_code, unused_imports)]

#[cfg(any(test, feature = "fuzzing"))]
pub(crate) mod fuzz;
#[cfg(test)]
mod fuzz_tests;

mod checksums_b3;
mod content_range;
pub(crate) mod journal;
pub(crate) mod resume_record;
mod retry_after;

pub(crate) use checksums_b3::parse_checksums_b3;
pub(crate) use content_range::{ContentRange, parse_content_range};
pub(crate) use retry_after::{RetryAfter, parse_retry_after};

use std::fmt;

/// Stable classification for a parser failure.
///
/// Error text never includes the rejected input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParseErrorKind {
    /// A `Content-Range` value has invalid syntax.
    InvalidContentRangeSyntax,
    /// A `Content-Range` value uses a range unit other than `bytes`.
    UnsupportedContentRangeUnit,
    /// A numeric component of a `Content-Range` value exceeds `u64`.
    ContentRangeNumberOverflow,
    /// The first byte position in a `Content-Range` value exceeds the last.
    ContentRangeStartAfterEnd,
    /// The complete length in a `Content-Range` value is not greater than the last byte.
    ContentRangeTotalNotGreaterThanEnd,
    /// A `Retry-After` value is neither a valid delay nor an HTTP date.
    InvalidRetryAfterSyntax,
    /// The delay-seconds component of a `Retry-After` value exceeds `u64`.
    RetryAfterNumberOverflow,
    /// An HTTP date in a `Retry-After` value is not a valid calendar value.
    InvalidRetryAfterDate,
    /// An HTTP date in a `Retry-After` value cannot be represented as a `SystemTime`.
    RetryAfterDateOutOfRange,
    /// A `CHECKSUMS.b3` payload has an invalid length.
    InvalidChecksumsB3Length,
    /// A `CHECKSUMS.b3` payload contains a non-hexadecimal byte in the digest.
    InvalidChecksumsB3Hex,
    /// A `CHECKSUMS.b3` payload has an invalid line ending.
    InvalidChecksumsB3LineEnding,
}

impl ParseErrorKind {
    /// Returns a stable, input-independent description of the failure.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidContentRangeSyntax => "invalid Content-Range syntax",
            Self::UnsupportedContentRangeUnit => "unsupported Content-Range unit",
            Self::ContentRangeNumberOverflow => "Content-Range number overflow",
            Self::ContentRangeStartAfterEnd => "Content-Range start exceeds end",
            Self::ContentRangeTotalNotGreaterThanEnd => {
                "Content-Range complete length does not exceed end"
            }
            Self::InvalidRetryAfterSyntax => "invalid Retry-After syntax",
            Self::RetryAfterNumberOverflow => "Retry-After delay overflow",
            Self::InvalidRetryAfterDate => "invalid Retry-After HTTP date",
            Self::RetryAfterDateOutOfRange => "Retry-After HTTP date out of range",
            Self::InvalidChecksumsB3Length => "invalid CHECKSUMS.b3 length",
            Self::InvalidChecksumsB3Hex => "invalid CHECKSUMS.b3 hexadecimal digest",
            Self::InvalidChecksumsB3LineEnding => "invalid CHECKSUMS.b3 line ending",
        }
    }
}

/// A parser error carrying a stable failure kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParseError {
    kind: ParseErrorKind,
}

impl ParseError {
    /// Creates an error for `kind`.
    pub(crate) const fn new(kind: ParseErrorKind) -> Self {
        Self { kind }
    }

    /// Returns the stable failure kind.
    pub(crate) const fn kind(self) -> ParseErrorKind {
        self.kind
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.kind.as_str())
    }
}

impl std::error::Error for ParseError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_is_static_and_does_not_echo_input() {
        let error = parse_content_range("bytes secret-value 0-1/2").unwrap_err();

        assert!(!error.to_string().contains("secret-value"));
        assert_eq!(error.to_string(), "invalid Content-Range syntax");
        assert_eq!(error.kind(), ParseErrorKind::InvalidContentRangeSyntax);
    }

    #[test]
    fn error_implements_std_error() {
        fn accepts_error(error: &dyn std::error::Error) -> String {
            error.to_string()
        }

        let error = ParseError::new(ParseErrorKind::RetryAfterNumberOverflow);
        assert_eq!(accepts_error(&error), "Retry-After delay overflow");
    }
}
