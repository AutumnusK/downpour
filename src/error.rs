//! Sanitized error types returned by `downpour`.

use std::fmt;
use std::io;

/// Broad category for a [`DownloadError`].
///
/// Each variant has a stable lowercase string representation returned by
/// [`DownloadErrorKind::as_str`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DownloadErrorKind {
    /// Caller-supplied input is invalid.
    Input,
    /// A value, response, or configuration failed validation.
    Validation,
    /// A network operation failed.
    Network,
    /// An operation exceeded its time limit.
    Timeout,
    /// An operation was cancelled by the caller.
    Cancelled,
    /// Downloaded or existing data failed an integrity check.
    Integrity,
    /// Access to a resource was denied.
    Permission,
    /// A requested resource or local file does not exist.
    NotFound,
    /// The requested operation conflicts with existing state.
    Conflict,
    /// A local storage operation failed.
    Storage,
    /// The requested capability is not supported.
    Unsupported,
    /// An unexpected internal failure occurred.
    Internal,
}

impl DownloadErrorKind {
    /// Returns the stable lowercase string for this error kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Validation => "validation",
            Self::Network => "network",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Integrity => "integrity",
            Self::Permission => "permission",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::Storage => "storage",
            Self::Unsupported => "unsupported",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for DownloadErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A sanitized error containing only an error kind and a static reason code.
///
/// A `DownloadError` never stores raw URLs, paths, tokens, or upstream error
/// messages. Its [`Display`](fmt::Display) implementation is the stable pair
/// `kind: reason_code`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DownloadError {
    kind: DownloadErrorKind,
    reason_code: &'static str,
}

impl DownloadError {
    /// Creates an error from a category and a fixed reason code.
    ///
    /// Callers should use a short, lowercase ASCII identifier such as
    /// `"http_timeout"` for `reason_code`. Runtime data must not be embedded in
    /// the code.
    #[must_use]
    pub const fn new(kind: DownloadErrorKind, reason_code: &'static str) -> Self {
        Self { kind, reason_code }
    }

    /// Returns the category of this error.
    #[must_use]
    pub const fn kind(&self) -> DownloadErrorKind {
        self.kind
    }

    /// Returns the fixed, sanitized reason code for this error.
    #[must_use]
    pub const fn reason_code(&self) -> &'static str {
        self.reason_code
    }
}

impl fmt::Display for DownloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.kind.as_str(), self.reason_code)
    }
}

impl std::error::Error for DownloadError {}

impl From<io::Error> for DownloadError {
    /// Converts a standard I/O error without retaining its message or payload.
    ///
    /// Kinds with a clear category are mapped directly. Ambiguous kinds map to
    /// [`DownloadErrorKind::Internal`] with a fixed `io_*` reason code.
    fn from(error: io::Error) -> Self {
        use io::ErrorKind as IoKind;

        let (kind, reason_code) = match error.kind() {
            IoKind::NotFound => (DownloadErrorKind::NotFound, "io_not_found"),
            IoKind::PermissionDenied => (DownloadErrorKind::Permission, "io_permission_denied"),
            IoKind::ConnectionRefused => (DownloadErrorKind::Network, "io_connection_refused"),
            IoKind::ConnectionReset => (DownloadErrorKind::Network, "io_connection_reset"),
            IoKind::ConnectionAborted => (DownloadErrorKind::Network, "io_connection_aborted"),
            IoKind::NotConnected => (DownloadErrorKind::Network, "io_not_connected"),
            IoKind::AddrInUse => (DownloadErrorKind::Network, "io_address_in_use"),
            IoKind::AddrNotAvailable => (DownloadErrorKind::Network, "io_address_not_available"),
            IoKind::BrokenPipe => (DownloadErrorKind::Network, "io_broken_pipe"),
            IoKind::AlreadyExists => (DownloadErrorKind::Conflict, "io_already_exists"),
            IoKind::InvalidInput => (DownloadErrorKind::Input, "io_invalid_input"),
            IoKind::InvalidData => (DownloadErrorKind::Validation, "io_invalid_data"),
            IoKind::TimedOut => (DownloadErrorKind::Timeout, "io_timed_out"),
            IoKind::WriteZero => (DownloadErrorKind::Storage, "io_write_zero"),
            IoKind::StorageFull => (DownloadErrorKind::Storage, "io_storage_full"),
            IoKind::FileTooLarge => (DownloadErrorKind::Storage, "io_file_too_large"),
            IoKind::UnexpectedEof => (DownloadErrorKind::Storage, "io_unexpected_eof"),
            IoKind::Unsupported => (DownloadErrorKind::Unsupported, "io_unsupported"),
            IoKind::OutOfMemory => (DownloadErrorKind::Internal, "io_out_of_memory"),
            IoKind::Interrupted => (DownloadErrorKind::Internal, "io_interrupted"),
            IoKind::WouldBlock => (DownloadErrorKind::Internal, "io_would_block"),
            _ => (DownloadErrorKind::Internal, "io_error"),
        };

        Self::new(kind, reason_code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KINDS: [(DownloadErrorKind, &str); 12] = [
        (DownloadErrorKind::Input, "input"),
        (DownloadErrorKind::Validation, "validation"),
        (DownloadErrorKind::Network, "network"),
        (DownloadErrorKind::Timeout, "timeout"),
        (DownloadErrorKind::Cancelled, "cancelled"),
        (DownloadErrorKind::Integrity, "integrity"),
        (DownloadErrorKind::Permission, "permission"),
        (DownloadErrorKind::NotFound, "not_found"),
        (DownloadErrorKind::Conflict, "conflict"),
        (DownloadErrorKind::Storage, "storage"),
        (DownloadErrorKind::Unsupported, "unsupported"),
        (DownloadErrorKind::Internal, "internal"),
    ];

    #[test]
    fn error_kind_strings_are_stable_and_lowercase() {
        for (kind, expected) in KINDS {
            assert_eq!(kind.as_str(), expected);
            assert_eq!(kind.to_string(), expected);
            assert!(
                expected
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
            );
        }
    }

    #[test]
    fn error_exposes_only_kind_and_reason_code() {
        let error = DownloadError::new(DownloadErrorKind::Network, "http_timeout");

        assert_eq!(error.kind(), DownloadErrorKind::Network);
        assert_eq!(error.reason_code(), "http_timeout");
        assert_eq!(error.to_string(), "network: http_timeout");
    }

    #[test]
    fn error_has_no_hidden_source() {
        fn assert_error_traits<T: std::error::Error + Send + Sync + 'static>() {}

        assert_error_traits::<DownloadError>();

        let error = DownloadError::new(DownloadErrorKind::Storage, "disk_full");
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn io_errors_map_to_sanitized_codes() {
        let cases = [
            (
                io::ErrorKind::NotFound,
                DownloadErrorKind::NotFound,
                "io_not_found",
            ),
            (
                io::ErrorKind::PermissionDenied,
                DownloadErrorKind::Permission,
                "io_permission_denied",
            ),
            (
                io::ErrorKind::ConnectionReset,
                DownloadErrorKind::Network,
                "io_connection_reset",
            ),
            (
                io::ErrorKind::InvalidData,
                DownloadErrorKind::Validation,
                "io_invalid_data",
            ),
            (
                io::ErrorKind::TimedOut,
                DownloadErrorKind::Timeout,
                "io_timed_out",
            ),
            (
                io::ErrorKind::StorageFull,
                DownloadErrorKind::Storage,
                "io_storage_full",
            ),
            (
                io::ErrorKind::Unsupported,
                DownloadErrorKind::Unsupported,
                "io_unsupported",
            ),
        ];

        for (io_kind, expected_kind, expected_code) in cases {
            let error = DownloadError::from(io::Error::new(io_kind, "sensitive details"));
            assert_eq!(error.kind(), expected_kind);
            assert_eq!(error.reason_code(), expected_code);
            assert_eq!(
                error.to_string(),
                format!("{expected_kind}: {expected_code}")
            );
        }
    }

    #[test]
    fn unknown_io_errors_do_not_leak_upstream_text() {
        let sensitive = "https://example.invalid/private?token=secret";
        let error = DownloadError::from(io::Error::other(sensitive));

        assert_eq!(error.kind(), DownloadErrorKind::Internal);
        assert_eq!(error.reason_code(), "io_error");
        assert_eq!(error.to_string(), "internal: io_error");
        assert!(!error.to_string().contains("example.invalid"));
        assert!(!error.to_string().contains("secret"));
        assert!(std::error::Error::source(&error).is_none());
    }
}
