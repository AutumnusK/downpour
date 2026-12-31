//! Local `BLAKE3-256` integrity helpers.
//!
//! The checks in this module verify downloaded bytes at rest. They complement,
//! but do not replace, protocol-native hashes or signatures supplied by a
//! server, CDN, or manifest.
//!
//! Hashing uses a fixed 64 KiB read buffer and single-threaded
//! [`blake3::Hasher::update`] calls. The module does not use `Rayon`'s global
//! thread pool, keeping memory and thread usage predictable for callers that
//! manage their own concurrency.
//!
//! Digests are non-secret values. Returned [`DownloadError`] values contain only
//! a category and a static reason code; file paths and upstream I/O messages
//! are never included.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::str::FromStr;

use crate::error::{DownloadError, DownloadErrorKind};
use crate::parse::{ParseErrorKind, parse_checksums_b3};

const HASH_BUFFER_SIZE: usize = 64 * 1024;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// A `BLAKE3-256` digest.
///
/// The value is stored as exactly 32 bytes. Its [`Display`](fmt::Display) and
/// [`to_hex`](Self::to_hex) representations use lowercase hexadecimal.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Blake3Digest([u8; 32]);

impl Blake3Digest {
    /// The digest length in bytes.
    pub const LENGTH: usize = 32;

    /// The digest length in lowercase hexadecimal characters.
    pub const HEX_LENGTH: usize = 64;

    /// Creates a digest from exactly 32 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Consumes the digest and returns its bytes.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Encodes the digest as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut output = String::with_capacity(Self::HEX_LENGTH);
        for byte in self.0 {
            output.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
            output.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
        }
        output
    }

    /// Parses a single-digest `CHECKSUMS.b3` payload.
    ///
    /// The payload must contain exactly 64 ASCII hexadecimal characters
    /// followed by no terminator, one LF, or one CRLF. Hexadecimal input is
    /// accepted in either case and normalized to digest bytes. BOMs, leading or
    /// trailing whitespace, filenames, extra lines, and bare CR are rejected.
    ///
    /// Malformed payloads return [`DownloadErrorKind::Input`] with an
    /// input-independent reason code. Rejected bytes are not echoed.
    pub fn parse(input: &[u8]) -> Result<Self, DownloadError> {
        parse_checksums_b3(input)
            .map(Self)
            .map_err(|error| digest_parse_error(error.kind()))
    }

    /// Parses a bare 64-character hexadecimal digest.
    ///
    /// Unlike [`parse`](Self::parse), this method does not accept a line
    /// terminator.
    pub fn from_hex(input: &str) -> Result<Self, DownloadError> {
        if input.len() != Self::HEX_LENGTH {
            return Err(DownloadError::new(
                DownloadErrorKind::Input,
                "invalid_digest_length",
            ));
        }
        Self::parse(input.as_bytes())
    }
}

impl fmt::Display for Blake3Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for Blake3Digest {
    type Err = DownloadError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::from_hex(input)
    }
}

impl AsRef<[u8]> for Blake3Digest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; 32]> for Blake3Digest {
    fn from(bytes: [u8; 32]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl From<Blake3Digest> for [u8; 32] {
    fn from(digest: Blake3Digest) -> Self {
        digest.into_bytes()
    }
}

impl TryFrom<&[u8]> for Blake3Digest {
    type Error = DownloadError;

    fn try_from(input: &[u8]) -> Result<Self, Self::Error> {
        Self::parse(input)
    }
}

/// Incremental `BLAKE3-256` hasher.
///
/// Updates are processed in the order supplied. Calling [`finalize`](Self::finalize)
/// does not consume the verifier, so it can be snapshotted and extended later.
#[derive(Clone, Default)]
pub struct Blake3Verifier {
    hasher: blake3::Hasher,
}

/// Alias for [`Blake3Verifier`] that emphasizes its role as an incremental hasher.
pub type Blake3Hasher = Blake3Verifier;

impl Blake3Verifier {
    /// Creates an empty verifier.
    #[must_use]
    pub fn new() -> Self {
        Self {
            hasher: blake3::Hasher::new(),
        }
    }

    /// Adds bytes to the running digest.
    pub fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    /// Reads all bytes from `reader` and adds them to the running digest.
    ///
    /// Reads use a fixed 64 KiB buffer. `Interrupted` errors are retried; other
    /// I/O errors are converted to sanitized [`DownloadError`] values without
    /// retaining upstream messages. Bytes read before an error remain in the
    /// verifier's state.
    pub fn update_reader<R: Read>(&mut self, reader: R) -> Result<(), DownloadError> {
        stream_reader(reader, |chunk| self.update(chunk)).map_err(DownloadError::from)
    }

    /// Finalizes the current state and returns its `BLAKE3-256` digest.
    #[must_use]
    pub fn finalize(&self) -> Blake3Digest {
        Blake3Digest(*self.hasher.finalize().as_bytes())
    }
}

/// Computes the `BLAKE3-256` digest of a byte slice.
#[must_use]
pub fn hash_bytes(data: &[u8]) -> Blake3Digest {
    let mut verifier = Blake3Verifier::new();
    verifier.update(data);
    verifier.finalize()
}

/// Computes the `BLAKE3-256` digest of all bytes from a reader.
///
/// Reads use a fixed 64 KiB buffer. I/O failures are returned as sanitized
/// [`DownloadError`] values.
pub fn hash_reader<R: Read>(reader: R) -> Result<Blake3Digest, DownloadError> {
    let mut verifier = Blake3Verifier::new();
    verifier.update_reader(reader)?;
    Ok(verifier.finalize())
}

/// Computes the `BLAKE3-256` digest of a file.
///
/// The file is read sequentially with a fixed 64 KiB buffer. A missing file
/// returns [`DownloadErrorKind::NotFound`]; other file failures return
/// [`DownloadErrorKind::Storage`] or [`DownloadErrorKind::Permission`] without
/// retaining the path or upstream error text.
pub fn hash_file(path: impl AsRef<Path>) -> Result<Blake3Digest, DownloadError> {
    let mut file = File::open(path.as_ref()).map_err(map_file_open_error)?;
    let mut verifier = Blake3Verifier::new();
    stream_reader(&mut file, |chunk| verifier.update(chunk)).map_err(map_file_read_error)?;
    Ok(verifier.finalize())
}

/// Compares a computed digest with an expected digest.
///
/// Returns [`DownloadErrorKind::Integrity`] with reason code `digest_mismatch`
/// when the values differ. Digests are non-secret, and the error does not
/// include either value.
pub fn verify_digest(computed: Blake3Digest, expected: Blake3Digest) -> Result<(), DownloadError> {
    if computed == expected {
        Ok(())
    } else {
        Err(DownloadError::new(
            DownloadErrorKind::Integrity,
            "digest_mismatch",
        ))
    }
}

/// Hashes a byte slice and verifies it against an expected digest.
pub fn verify_bytes(data: &[u8], expected: Blake3Digest) -> Result<(), DownloadError> {
    verify_digest(hash_bytes(data), expected)
}

/// Hashes all bytes from a reader and verifies them against an expected digest.
pub fn verify_reader<R: Read>(reader: R, expected: Blake3Digest) -> Result<(), DownloadError> {
    verify_digest(hash_reader(reader)?, expected)
}

/// Hashes a file and verifies it against an expected digest.
pub fn verify_file(path: impl AsRef<Path>, expected: Blake3Digest) -> Result<(), DownloadError> {
    verify_digest(hash_file(path)?, expected)
}

fn stream_reader<R, F>(mut reader: R, mut on_chunk: F) -> io::Result<()>
where
    R: Read,
    F: FnMut(&[u8]),
{
    let mut buffer = vec![0_u8; HASH_BUFFER_SIZE];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(count) => on_chunk(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn map_file_open_error(error: io::Error) -> DownloadError {
    match error.kind() {
        io::ErrorKind::NotFound => {
            DownloadError::new(DownloadErrorKind::NotFound, "file_not_found")
        }
        io::ErrorKind::PermissionDenied => {
            DownloadError::new(DownloadErrorKind::Permission, "file_permission_denied")
        }
        _ => DownloadError::new(DownloadErrorKind::Storage, "file_open_failed"),
    }
}

fn map_file_read_error(error: io::Error) -> DownloadError {
    match error.kind() {
        io::ErrorKind::NotFound => {
            DownloadError::new(DownloadErrorKind::NotFound, "file_not_found")
        }
        io::ErrorKind::PermissionDenied => {
            DownloadError::new(DownloadErrorKind::Permission, "file_permission_denied")
        }
        _ => DownloadError::new(DownloadErrorKind::Storage, "file_read_failed"),
    }
}

fn digest_parse_error(kind: ParseErrorKind) -> DownloadError {
    let reason_code = match kind {
        ParseErrorKind::InvalidChecksumsB3Length => "invalid_digest_length",
        ParseErrorKind::InvalidChecksumsB3Hex => "invalid_digest_hex",
        ParseErrorKind::InvalidChecksumsB3LineEnding => "invalid_digest_line_ending",
        _ => "invalid_digest",
    };
    DownloadError::new(DownloadErrorKind::Input, reason_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;
    use std::fs;
    use std::io::{Cursor, ErrorKind};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const EMPTY_DIGEST_HEX: &str =
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
    const ABC_DIGEST_HEX: &str = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";

    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

    struct TempFile {
        path: PathBuf,
    }

    impl TempFile {
        fn new(contents: &[u8]) -> Self {
            let path = unique_temp_path("data");
            fs::write(&path, contents).unwrap();
            Self { path }
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    fn unique_temp_path(label: &str) -> PathBuf {
        let process_id = std::process::id();
        loop {
            let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("downpour-verify-{label}-{process_id}-{id}.bin"));
            if !path.exists() {
                return path;
            }
        }
    }

    fn digest_from_hex(hex: &str) -> Blake3Digest {
        Blake3Digest::from_hex(hex).unwrap()
    }

    fn sample_bytes(length: usize) -> Vec<u8> {
        (0..length)
            .map(|index| ((index * 31 + 17) % 251) as u8)
            .collect()
    }

    struct ChunkedReader<'a> {
        data: &'a [u8],
        position: usize,
        max_chunk: usize,
        largest_request: usize,
    }

    impl Read for ChunkedReader<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.largest_request = self.largest_request.max(buffer.len());
            let remaining = &self.data[self.position..];
            let count = remaining.len().min(buffer.len()).min(self.max_chunk);
            buffer[..count].copy_from_slice(&remaining[..count]);
            self.position += count;
            Ok(count)
        }
    }

    struct FailingReader {
        kind: ErrorKind,
        message: &'static str,
    }

    impl Read for FailingReader {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(self.kind, self.message))
        }
    }

    #[test]
    fn digest_accessors_and_hex_round_trip() {
        let bytes: [u8; 32] = std::array::from_fn(|index| (index as u8).wrapping_mul(17));
        let digest = Blake3Digest::from_bytes(bytes);
        let mut expected_hex = String::with_capacity(Blake3Digest::HEX_LENGTH);
        for byte in bytes {
            expected_hex.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
            expected_hex.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
        }

        assert_eq!(digest.as_bytes(), &bytes);
        assert_eq!(digest.into_bytes(), bytes);
        assert_eq!(digest.to_hex(), expected_hex);
        assert_eq!(digest.to_string(), expected_hex);
        assert!(expected_hex.bytes().all(|byte| !byte.is_ascii_uppercase()));

        let parsed_from_str: Blake3Digest = expected_hex.parse().unwrap();
        assert_eq!(parsed_from_str, digest);
        assert_eq!(Blake3Digest::from_hex(&expected_hex).unwrap(), digest);
        assert_eq!(
            Blake3Digest::try_from(expected_hex.as_bytes()).unwrap(),
            digest
        );
        assert_eq!(Blake3Digest::from(bytes), digest);
        assert_eq!(<[u8; 32]>::from(digest), bytes);
        assert_eq!(AsRef::<[u8]>::as_ref(&digest), bytes.as_slice());
    }

    #[test]
    fn official_blake3_vectors_match() {
        assert_eq!(hash_bytes(b"").to_hex(), EMPTY_DIGEST_HEX);
        assert_eq!(hash_bytes(b"abc").to_hex(), ABC_DIGEST_HEX);

        let empty = Blake3Verifier::new().finalize();
        assert_eq!(empty, digest_from_hex(EMPTY_DIGEST_HEX));

        let mut verifier = Blake3Verifier::new();
        verifier.update(b"a");
        verifier.update(b"bc");
        assert_eq!(verifier.finalize(), digest_from_hex(ABC_DIGEST_HEX));
    }

    #[test]
    fn parse_follows_checksums_b3_contract() {
        let expected = digest_from_hex(EMPTY_DIGEST_HEX);
        let upper = EMPTY_DIGEST_HEX.to_ascii_uppercase();
        let mixed = "aF1349B9f5F9a1A6A0404Dea36DcC9499bCb25C9aDc112b7cC9A93cAe41f3262";

        for input in [
            EMPTY_DIGEST_HEX.as_bytes(),
            upper.as_bytes(),
            mixed.as_bytes(),
        ] {
            assert_eq!(Blake3Digest::parse(input).unwrap(), expected);
        }

        let mut with_lf = upper.into_bytes();
        with_lf.push(b'\n');
        assert_eq!(Blake3Digest::parse(&with_lf).unwrap(), expected);

        let mut with_crlf = EMPTY_DIGEST_HEX.as_bytes().to_vec();
        with_crlf.extend_from_slice(b"\r\n");
        assert_eq!(Blake3Digest::parse(&with_crlf).unwrap(), expected);
        assert_eq!(
            Blake3Digest::try_from(with_crlf.as_slice()).unwrap(),
            expected
        );
    }

    #[test]
    fn bare_hex_parsing_is_strict() {
        let expected = digest_from_hex(EMPTY_DIGEST_HEX);
        let upper = EMPTY_DIGEST_HEX.to_ascii_uppercase();
        assert_eq!(Blake3Digest::from_hex(&upper).unwrap(), expected);
        assert_eq!(upper.parse::<Blake3Digest>().unwrap(), expected);

        let with_lf = format!("{EMPTY_DIGEST_HEX}\n");
        let error = Blake3Digest::from_hex(&with_lf).unwrap_err();
        assert_eq!(error.kind(), DownloadErrorKind::Input);
        assert_eq!(error.reason_code(), "invalid_digest_length");
        assert!(with_lf.parse::<Blake3Digest>().is_err());
    }

    #[test]
    fn malformed_digests_use_sanitized_errors() {
        let mut trailing_space = EMPTY_DIGEST_HEX.as_bytes().to_vec();
        trailing_space.push(b' ');
        let mut leading_space = vec![b' '];
        leading_space.extend_from_slice(EMPTY_DIGEST_HEX.as_bytes());
        let mut with_filename = EMPTY_DIGEST_HEX.as_bytes().to_vec();
        with_filename.extend_from_slice(b"  secret-file.bin\n");
        let mut with_bom = vec![0xef, 0xbb, 0xbf];
        with_bom.extend_from_slice(EMPTY_DIGEST_HEX.as_bytes());
        let mut extra_line = EMPTY_DIGEST_HEX.as_bytes().to_vec();
        extra_line.extend_from_slice(b"\nsecond-secret\n");
        let mut bare_cr = EMPTY_DIGEST_HEX.as_bytes().to_vec();
        bare_cr.push(b'\r');
        let mut two_lf = EMPTY_DIGEST_HEX.as_bytes().to_vec();
        two_lf.extend_from_slice(b"\n\n");
        let invalid_hex =
            b"gF1349B9F5F9A1A6A0404DEA36DCC9499BCB25C9ADC112B7CC9A93CAE41F3262".to_vec();

        let cases = [
            (b"".as_slice(), "invalid_digest_length"),
            (b"af1349b9".as_slice(), "invalid_digest_length"),
            (trailing_space.as_slice(), "invalid_digest_length"),
            (leading_space.as_slice(), "invalid_digest_length"),
            (with_filename.as_slice(), "invalid_digest_length"),
            (with_bom.as_slice(), "invalid_digest_length"),
            (extra_line.as_slice(), "invalid_digest_length"),
            (invalid_hex.as_slice(), "invalid_digest_hex"),
            (bare_cr.as_slice(), "invalid_digest_line_ending"),
            (two_lf.as_slice(), "invalid_digest_line_ending"),
        ];

        for (input, expected_reason) in cases {
            let error = Blake3Digest::parse(input).unwrap_err();
            assert_eq!(error.kind(), DownloadErrorKind::Input);
            assert_eq!(error.reason_code(), expected_reason);
            assert!(error.source().is_none());
            let rendered = error.to_string();
            assert!(!rendered.contains("secret"));
            assert!(!rendered.contains(EMPTY_DIGEST_HEX));
            assert!(!rendered.contains("second-secret"));
        }
    }

    #[test]
    fn incremental_updates_match_one_shot_across_boundaries() {
        let data = sample_bytes(HASH_BUFFER_SIZE * 2 + 1_337);
        let expected = hash_bytes(&data);
        assert_eq!(expected.as_bytes(), blake3::hash(&data).as_bytes());

        let split_points = [
            0,
            1,
            63,
            64,
            1_023,
            1_024,
            1_025,
            65_535,
            65_536,
            65_537,
            data.len(),
        ];
        for split in split_points {
            let mut verifier = Blake3Verifier::default();
            verifier.update(&data[..split]);
            verifier.update(&data[split..]);
            assert_eq!(verifier.finalize(), expected);
            assert_eq!(verifier.finalize(), expected);
        }

        let mut verifier = Blake3Verifier::new();
        for chunk in data.chunks(1_337) {
            verifier.update(chunk);
        }
        assert_eq!(verifier.finalize(), expected);
    }

    #[test]
    fn reader_hashing_is_bounded_and_matches_bytes() {
        let data = sample_bytes(HASH_BUFFER_SIZE * 2 + 5_123);
        let expected = hash_bytes(&data);
        let mut reader = ChunkedReader {
            data: &data,
            position: 0,
            max_chunk: 997,
            largest_request: 0,
        };

        let digest = hash_reader(&mut reader).unwrap();
        assert_eq!(digest, expected);
        assert_eq!(reader.position, data.len());
        assert_eq!(reader.largest_request, HASH_BUFFER_SIZE);

        let mut verifier = Blake3Verifier::new();
        verifier.update(&data[..123]);
        verifier.update_reader(Cursor::new(&data[123..])).unwrap();
        assert_eq!(verifier.finalize(), expected);
        verify_reader(Cursor::new(&data), expected).unwrap();
    }

    #[test]
    fn files_are_hashed_and_verified_including_empty_input() {
        let data = sample_bytes(HASH_BUFFER_SIZE + 257);
        let expected = hash_bytes(&data);
        let file = TempFile::new(&data);

        assert_eq!(hash_file(&file.path).unwrap(), expected);
        verify_file(&file.path, expected).unwrap();

        let empty_file = TempFile::new(&[]);
        assert_eq!(
            hash_file(&empty_file.path).unwrap(),
            digest_from_hex(EMPTY_DIGEST_HEX)
        );
        verify_file(&empty_file.path, digest_from_hex(EMPTY_DIGEST_HEX)).unwrap();
        verify_bytes(b"", digest_from_hex(EMPTY_DIGEST_HEX)).unwrap();
    }

    #[test]
    fn mismatches_return_sanitized_integrity_errors() {
        let computed = hash_bytes(b"payload");
        let mut wrong_bytes = computed.into_bytes();
        wrong_bytes[0] ^= 1;
        let expected = Blake3Digest::from_bytes(wrong_bytes);
        let expected_error = DownloadError::new(DownloadErrorKind::Integrity, "digest_mismatch");

        let errors = [
            verify_digest(computed, expected).unwrap_err(),
            verify_bytes(b"payload", expected).unwrap_err(),
            verify_reader(Cursor::new(b"payload"), expected).unwrap_err(),
        ];
        for error in errors {
            assert_eq!(error, expected_error);
            assert_eq!(error.kind(), DownloadErrorKind::Integrity);
            assert_eq!(error.reason_code(), "digest_mismatch");
            assert_eq!(error.to_string(), "integrity: digest_mismatch");
            assert!(error.source().is_none());
            assert!(!error.to_string().contains(&computed.to_hex()));
            assert!(!error.to_string().contains(&expected.to_hex()));
        }

        let file = TempFile::new(b"payload");
        assert_eq!(verify_file(&file.path, expected), Err(expected_error));
        verify_digest(computed, computed).unwrap();
        verify_bytes(b"payload", computed).unwrap();
        verify_file(&file.path, computed).unwrap();
    }

    #[test]
    fn missing_files_return_sanitized_not_found_errors() {
        let path = unique_temp_path("secret-token");
        let errors = [
            hash_file(&path).unwrap_err(),
            verify_file(&path, digest_from_hex(EMPTY_DIGEST_HEX)).unwrap_err(),
        ];

        for error in errors {
            assert_eq!(error.kind(), DownloadErrorKind::NotFound);
            assert_eq!(error.reason_code(), "file_not_found");
            assert_eq!(error.to_string(), "not_found: file_not_found");
            assert!(error.source().is_none());
            assert!(!error.to_string().contains("secret-token"));
            assert!(!error.to_string().contains(&path.display().to_string()));
        }
    }

    #[test]
    fn reader_errors_are_mapped_without_leaking_upstream_text() {
        let other = hash_reader(FailingReader {
            kind: ErrorKind::Other,
            message: "https://example.invalid/private?token=secret",
        })
        .unwrap_err();
        assert_eq!(other.kind(), DownloadErrorKind::Internal);
        assert_eq!(other.reason_code(), "io_error");
        assert_eq!(other.to_string(), "internal: io_error");
        assert!(other.source().is_none());
        assert!(!other.to_string().contains("secret"));

        let unexpected_eof = hash_reader(FailingReader {
            kind: ErrorKind::UnexpectedEof,
            message: "sensitive upstream message",
        })
        .unwrap_err();
        assert_eq!(unexpected_eof.kind(), DownloadErrorKind::Storage);
        assert_eq!(unexpected_eof.reason_code(), "io_unexpected_eof");

        let not_found = hash_reader(FailingReader {
            kind: ErrorKind::NotFound,
            message: "sensitive upstream message",
        })
        .unwrap_err();
        assert_eq!(not_found.kind(), DownloadErrorKind::NotFound);
        assert_eq!(not_found.reason_code(), "io_not_found");
        assert!(!not_found.to_string().contains("sensitive"));
    }
}
