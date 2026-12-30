//! Bounded parsing for append-only journal frames.
//!
//! The file-backed journal API and the in-memory fuzzing surface both use the
//! parser in this module. The parser never allocates a payload from an
//! untrusted length until the payload fits configured limits and the complete
//! frame is present in the input.

use std::io::{self, Read};

use crate::error::{DownloadError, DownloadErrorKind};

/// Eight-byte frame magic: ASCII `DPJRNL` followed by two zero bytes.
pub const JOURNAL_MAGIC: [u8; 8] = *b"DPJRNL\0\0";
/// Binary frame format version written and accepted by this module.
pub const JOURNAL_FORMAT_VERSION: u16 = 1;
/// Length in bytes of every journal frame header.
pub const JOURNAL_HEADER_LEN: usize = 54;
/// Length in bytes of the BLAKE3-256 checksum stored in every frame header.
pub const JOURNAL_CHECKSUM_LEN: usize = 32;

/// Default maximum payload size, in bytes, accepted by a journal.
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Default maximum total journal size, in bytes.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum number of frames in a journal.
pub const DEFAULT_MAX_RECORDS: usize = 65_536;

/// Hard ceiling for configured payload size, in bytes.
pub const HARD_MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
/// Hard ceiling for configured total journal size, in bytes.
pub const HARD_MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
/// Hard ceiling for the configured number of frames in a journal.
pub const HARD_MAX_RECORDS: usize = 1_048_576;

pub(crate) const VERSION_OFFSET: usize = 8;
pub(crate) const SEQUENCE_OFFSET: usize = 10;
pub(crate) const PAYLOAD_LEN_OFFSET: usize = 18;
pub(crate) const CHECKSUM_OFFSET: usize = 22;
pub(crate) const CHECKSUM_INPUT_LEN: usize = CHECKSUM_OFFSET;

/// Resource limits applied while reading and appending journal frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JournalLimits {
    /// Maximum payload length in bytes for one frame.
    pub max_payload_bytes: usize,
    /// Maximum total size of the journal file in bytes.
    pub max_file_bytes: u64,
    /// Maximum number of frames in the journal.
    pub max_records: usize,
}

impl Default for JournalLimits {
    fn default() -> Self {
        Self {
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl JournalLimits {
    /// Validates these limits against the supported hard ceilings.
    ///
    /// A valid configuration must allow at least one zero-length payload,
    /// keep every individual payload within the documented hard maximum, and
    /// keep the total file and record limits within their hard ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadErrorKind::Validation`] with reason code
    /// `journal_invalid_limits` when the payload limit is zero, the file limit
    /// cannot hold a zero-length frame, the record limit is zero, or any limit
    /// exceeds a supported hard ceiling.
    pub fn validate(self) -> Result<(), DownloadError> {
        let minimum_file_bytes = u64::try_from(JOURNAL_HEADER_LEN).unwrap_or(u64::MAX);
        if self.max_payload_bytes == 0
            || self.max_payload_bytes > HARD_MAX_PAYLOAD_BYTES
            || u64::try_from(self.max_payload_bytes)
                .is_ok_and(|length| length > u64::from(u32::MAX))
            || self.max_file_bytes < minimum_file_bytes
            || self.max_file_bytes > HARD_MAX_FILE_BYTES
            || self.max_records == 0
            || self.max_records > HARD_MAX_RECORDS
        {
            return Err(invalid_limits_error());
        }
        Ok(())
    }
}

/// One validated frame decoded from a streaming or in-memory journal.
#[derive(Debug)]
pub(crate) struct ParsedJournalFrame {
    pub(crate) sequence: u64,
    pub(crate) payload: Vec<u8>,
}

/// Description of the first invalid frame in a damaged journal tail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct JournalTailDamage {
    pub(crate) offset: u64,
    pub(crate) error: DownloadError,
}

/// Result of scanning a journal prefix.
#[derive(Debug)]
pub(crate) struct JournalScan {
    pub(crate) frames: Vec<ParsedJournalFrame>,
    pub(crate) valid_bytes: u64,
    pub(crate) damaged_tail: Option<JournalTailDamage>,
}

/// Scans a readable journal stream with a known total byte length.
///
/// `reader` must be positioned at byte zero. The caller must supply the exact
/// stream length so truncation and size-limit decisions never require an
/// unbounded read-ahead allocation.
pub(crate) fn scan_journal_reader<R: Read>(
    reader: &mut R,
    file_len: u64,
    limits: JournalLimits,
) -> Result<JournalScan, DownloadError> {
    limits.validate()?;
    if file_len > limits.max_file_bytes {
        return Err(file_too_large_error());
    }

    let mut frames = Vec::new();
    let mut offset = 0_u64;
    let mut valid_bytes = 0_u64;
    let max_payload_u64 = u64::try_from(limits.max_payload_bytes).unwrap_or(u64::MAX);

    loop {
        let mut header = [0_u8; JOURNAL_HEADER_LEN];
        match read_part(reader, &mut header)? {
            ReadPart::EndOfFile => break,
            ReadPart::Truncated => {
                return Ok(damaged_result(
                    frames,
                    valid_bytes,
                    offset,
                    truncated_header_error(),
                ));
            }
            ReadPart::Complete => {}
        }

        if header[..JOURNAL_MAGIC.len()] != JOURNAL_MAGIC {
            return Ok(damaged_result(
                frames,
                valid_bytes,
                offset,
                bad_magic_error(),
            ));
        }

        let version = u16::from_le_bytes([header[VERSION_OFFSET], header[VERSION_OFFSET + 1]]);
        if version != JOURNAL_FORMAT_VERSION {
            return Ok(damaged_result(
                frames,
                valid_bytes,
                offset,
                unsupported_version_error(),
            ));
        }

        let payload_len_u32 = u32::from_le_bytes([
            header[PAYLOAD_LEN_OFFSET],
            header[PAYLOAD_LEN_OFFSET + 1],
            header[PAYLOAD_LEN_OFFSET + 2],
            header[PAYLOAD_LEN_OFFSET + 3],
        ]);
        let payload_len_u64 = u64::from(payload_len_u32);

        let sequence = u64::from_le_bytes([
            header[SEQUENCE_OFFSET],
            header[SEQUENCE_OFFSET + 1],
            header[SEQUENCE_OFFSET + 2],
            header[SEQUENCE_OFFSET + 3],
            header[SEQUENCE_OFFSET + 4],
            header[SEQUENCE_OFFSET + 5],
            header[SEQUENCE_OFFSET + 6],
            header[SEQUENCE_OFFSET + 7],
        ]);
        let expected_sequence = match frames.last() {
            Some(frame) => match frame.sequence.checked_add(1) {
                Some(sequence) => sequence,
                None => {
                    return Ok(damaged_result(
                        frames,
                        valid_bytes,
                        offset,
                        sequence_mismatch_error(),
                    ));
                }
            },
            None => 1,
        };
        if sequence != expected_sequence {
            return Ok(damaged_result(
                frames,
                valid_bytes,
                offset,
                sequence_mismatch_error(),
            ));
        }

        let frame_len = header_len_u64()
            .checked_add(payload_len_u64)
            .ok_or_else(file_too_large_error)?;
        let next_offset = offset
            .checked_add(frame_len)
            .ok_or_else(file_too_large_error)?;

        if next_offset > file_len {
            let error = if payload_len_u64 > max_payload_u64 {
                payload_too_large_error()
            } else {
                truncated_payload_error()
            };
            return Ok(damaged_result(frames, valid_bytes, offset, error));
        }
        if next_offset > limits.max_file_bytes {
            return Err(file_too_large_error());
        }

        let payload_len =
            usize::try_from(payload_len_u32).map_err(|_| payload_too_large_error())?;
        if payload_len > limits.max_payload_bytes {
            return Err(payload_too_large_error());
        }

        let mut payload = Vec::new();
        payload
            .try_reserve_exact(payload_len)
            .map_err(|_| allocation_error())?;
        payload.resize(payload_len, 0);

        match read_part(reader, &mut payload)? {
            ReadPart::Complete => {}
            ReadPart::EndOfFile | ReadPart::Truncated => {
                return Ok(damaged_result(
                    frames,
                    valid_bytes,
                    offset,
                    truncated_payload_error(),
                ));
            }
        }

        let checksum = frame_checksum(&header[..CHECKSUM_INPUT_LEN], &payload);
        if checksum.as_bytes() != &header[CHECKSUM_OFFSET..JOURNAL_HEADER_LEN] {
            return Ok(damaged_result(
                frames,
                valid_bytes,
                offset,
                checksum_mismatch_error(),
            ));
        }

        if frames.len() >= limits.max_records {
            return Err(record_limit_error());
        }

        frames.push(ParsedJournalFrame { sequence, payload });
        valid_bytes = next_offset;
        offset = next_offset;
    }

    Ok(JournalScan {
        frames,
        valid_bytes,
        damaged_tail: None,
    })
}

/// Scans an in-memory journal without touching the file system.
pub(crate) fn scan_journal_bytes(
    input: &[u8],
    limits: JournalLimits,
) -> Result<JournalScan, DownloadError> {
    let mut reader = input;
    let file_len = u64::try_from(input.len()).map_err(|_| file_too_large_error())?;
    scan_journal_reader(&mut reader, file_len, limits)
}

fn damaged_result(
    frames: Vec<ParsedJournalFrame>,
    valid_bytes: u64,
    offset: u64,
    error: DownloadError,
) -> JournalScan {
    JournalScan {
        frames,
        valid_bytes,
        damaged_tail: Some(JournalTailDamage { offset, error }),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadPart {
    Complete,
    EndOfFile,
    Truncated,
}

fn read_part<R: Read>(reader: &mut R, buffer: &mut [u8]) -> Result<ReadPart, DownloadError> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) if filled == 0 => return Ok(ReadPart::EndOfFile),
            Ok(0) => return Ok(ReadPart::Truncated),
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(DownloadError::from(error)),
        }
    }
    Ok(ReadPart::Complete)
}

/// Computes the BLAKE3 checksum stored in a frame header.
pub(crate) fn frame_checksum(header_prefix: &[u8], payload: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(header_prefix);
    hasher.update(payload);
    hasher.finalize()
}

pub(crate) fn header_len_u64() -> u64 {
    u64::try_from(JOURNAL_HEADER_LEN).unwrap_or(u64::MAX)
}

pub(crate) fn invalid_limits_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, "journal_invalid_limits")
}

pub(crate) fn file_too_large_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, "journal_file_too_large")
}

pub(crate) fn record_limit_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, "journal_record_limit")
}

pub(crate) fn payload_too_large_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, "journal_payload_too_large")
}

fn bad_magic_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Integrity, "journal_bad_magic")
}

fn unsupported_version_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Integrity, "journal_unsupported_version")
}

fn sequence_mismatch_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Integrity, "journal_sequence_mismatch")
}

fn truncated_header_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Integrity, "journal_truncated_header")
}

fn truncated_payload_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Integrity, "journal_truncated_payload")
}

fn checksum_mismatch_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Integrity, "journal_checksum_mismatch")
}

pub(crate) fn sequence_exhausted_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Conflict, "journal_sequence_exhausted")
}

pub(crate) fn storage_poisoned_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Storage, "journal_storage_poisoned")
}

fn allocation_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Internal, "journal_allocation_failed")
}
