//! Append-only checkpoint journal framing and recovery.
//!
//! # Frame format
//!
//! A journal is a concatenation of frames with no file header, footer, or
//! padding. Every integer field is little-endian.
//!
//! | Offset | Size | Field |
//! | ---: | ---: | --- |
//! | 0 | 8 | Magic bytes: ASCII `DPJRNL`, followed by two zero bytes |
//! | 8 | 2 | Format version: `u16`, currently `1` |
//! | 10 | 8 | Sequence number: `u64`, starting at `1` and increasing by one |
//! | 18 | 4 | Payload length in bytes: `u32` |
//! | 22 | 32 | Raw BLAKE3-256 checksum of header bytes `0..22` and the payload |
//! | 54 | N | Opaque payload bytes |
//!
//! The fixed header is 54 bytes and a frame is `54 + N` bytes long. The
//! checksum does not cover itself. Sequence numbers are contiguous: the first
//! frame must have sequence `1`, and every later frame must have the previous
//! sequence plus one.
//!
//! # Limits and recovery
//!
//! [`JournalLimits`] bounds payload size, total journal size, and record count.
//! Hard ceilings prevent callers from configuring limits that would defeat
//! those bounds. The reader never allocates a payload from an untrusted length
//! until the length is within limits and the complete frame exists in the
//! file.
//!
//! A journal is an append-only log, so the first malformed or incomplete frame
//! marks the start of a damaged tail. [`JournalReader`] returns every valid
//! frame before that point, the length of the valid prefix, and a
//! [`JournalDamage`] value describing the first invalid frame. Format and
//! truncation failures are exposed as stable, sanitized [`DownloadError`]
//! values that never contain file contents, paths, or decoded field values.
//! Limit violations for an otherwise readable prefix are returned as errors
//! rather than silently truncating valid records. A truncated frame that
//! claims an oversized payload is treated as tail damage, while a complete
//! frame that exceeds the configured payload limit is a hard error because it
//! may be a valid record written under a different configuration.
//!
//! [`JournalAppender::open`] performs the same scan. When a damaged tail is
//! present, it truncates the file to the valid prefix and synchronizes that
//! truncation before accepting new appends. Everything from the first invalid
//! byte through the previous end of file is discarded; the valid prefix is
//! never rewritten. If the first byte is invalid, the valid prefix is empty
//! and the file is truncated to zero bytes.
//!
//! # Durability and scope
//!
//! This module writes and synchronizes journal frames only. To persist a
//! checkpoint safely, callers must enforce this order:
//!
//! 1. Write downloaded data and synchronize the partial data file.
//! 2. Append the checkpoint frame with [`JournalAppender::append`].
//! 3. Synchronize the journal with [`JournalAppender::sync_data`], or use
//!    [`JournalAppender::append_durable`] for steps 2 and 3 together.
//!
//! The module does not open or synchronize the partial data file, rename a
//! completed download, or synchronize its parent directory. It does not read
//! the wall clock, generate identifiers, interpret payloads, or store URLs or
//! secrets. Payloads are opaque caller-owned bytes.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::error::{DownloadError, DownloadErrorKind};

const VERSION_OFFSET: usize = 8;
const SEQUENCE_OFFSET: usize = 10;
const PAYLOAD_LEN_OFFSET: usize = 18;
const CHECKSUM_OFFSET: usize = 22;
const CHECKSUM_INPUT_LEN: usize = CHECKSUM_OFFSET;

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

/// One validated journal frame returned by a reader.
///
/// Frames are immutable values. The [`fmt::Debug`] implementation reports the
/// sequence number and payload length without printing the opaque payload.
#[derive(Clone, Eq, PartialEq)]
pub struct JournalFrame {
    sequence: u64,
    payload: Vec<u8>,
}

impl JournalFrame {
    /// Creates a frame from a positive sequence number and owned payload.
    ///
    /// This constructor validates the per-frame hard limits. Journal-wide
    /// limits, contiguous sequence ordering, and file-size limits are checked
    /// when frames are read or appended.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadErrorKind::Input`] with reason code
    /// `journal_invalid_sequence` when `sequence` is zero, or
    /// [`DownloadErrorKind::Validation`] with reason code
    /// `journal_payload_too_large` when the payload exceeds the hard ceiling.
    pub fn new(sequence: u64, payload: impl Into<Vec<u8>>) -> Result<Self, DownloadError> {
        if sequence == 0 {
            return Err(DownloadError::new(
                DownloadErrorKind::Input,
                "journal_invalid_sequence",
            ));
        }

        let payload = payload.into();
        if payload.len() > HARD_MAX_PAYLOAD_BYTES {
            return Err(payload_too_large_error());
        }

        Ok(Self { sequence, payload })
    }

    /// Returns the frame's sequence number.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the opaque payload bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Consumes the frame and returns its opaque payload bytes.
    #[must_use]
    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }
}

impl fmt::Debug for JournalFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JournalFrame")
            .field("sequence", &self.sequence)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// Description of the first damaged or truncated frame in a journal tail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JournalDamage {
    offset: u64,
    error: DownloadError,
}

impl JournalDamage {
    /// Returns the byte offset where the damaged tail begins.
    #[must_use]
    pub const fn offset(self) -> u64 {
        self.offset
    }

    /// Returns the stable, sanitized error that ended valid-prefix scanning.
    #[must_use]
    pub const fn error(self) -> DownloadError {
        self.error
    }
}

/// Result of scanning a journal up to its first invalid frame.
#[derive(Debug)]
pub struct JournalRead {
    frames: Vec<JournalFrame>,
    valid_bytes: u64,
    damaged_tail: Option<JournalDamage>,
}

impl JournalRead {
    /// Returns the valid frame prefix in sequence order.
    #[must_use]
    pub fn frames(&self) -> &[JournalFrame] {
        &self.frames
    }

    /// Consumes this result and returns the valid frame prefix.
    #[must_use]
    pub fn into_frames(self) -> Vec<JournalFrame> {
        self.frames
    }

    /// Returns the number of valid frames in the prefix.
    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Returns `true` when the valid prefix contains no frames.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Returns the byte length of the valid prefix.
    ///
    /// When a damaged tail is present, this is also the offset at which that
    /// tail begins.
    #[must_use]
    pub const fn valid_bytes(&self) -> u64 {
        self.valid_bytes
    }

    /// Returns `true` when scanning stopped at a damaged or truncated frame.
    #[must_use]
    pub const fn has_damaged_tail(&self) -> bool {
        self.damaged_tail.is_some()
    }

    /// Returns the damaged-tail details, if any.
    #[must_use]
    pub const fn damaged_tail(&self) -> Option<JournalDamage> {
        self.damaged_tail
    }

    /// Returns the sanitized error that ended scanning, if the tail is damaged.
    #[must_use]
    pub const fn damaged_tail_error(&self) -> Option<DownloadError> {
        match self.damaged_tail {
            Some(damage) => Some(damage.error),
            None => None,
        }
    }

    /// Returns the last valid sequence number, if the prefix is non-empty.
    #[must_use]
    pub fn last_sequence(&self) -> Option<u64> {
        self.frames.last().map(JournalFrame::sequence)
    }

    /// Returns the next contiguous sequence number after this prefix.
    ///
    /// An empty prefix starts at sequence `1`. `None` means the last valid
    /// frame already uses [`u64::MAX`].
    #[must_use]
    pub fn next_sequence(&self) -> Option<u64> {
        match self.last_sequence() {
            Some(sequence) => sequence.checked_add(1),
            None => Some(1),
        }
    }
}

/// Bounded reader for append-only journal files.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JournalReader {
    limits: JournalLimits,
}

impl JournalReader {
    /// Creates a reader after validating the supplied limits.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadErrorKind::Validation`] with reason code
    /// `journal_invalid_limits` when `limits` is invalid.
    pub fn new(limits: JournalLimits) -> Result<Self, DownloadError> {
        limits.validate()?;
        Ok(Self { limits })
    }

    /// Creates a reader with [`JournalLimits::default`].
    #[must_use]
    pub const fn with_default_limits() -> Self {
        Self {
            limits: JournalLimits {
                max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
                max_file_bytes: DEFAULT_MAX_FILE_BYTES,
                max_records: DEFAULT_MAX_RECORDS,
            },
        }
    }

    /// Returns the limits applied by this reader.
    #[must_use]
    pub const fn limits(self) -> JournalLimits {
        self.limits
    }

    /// Reads `path` and returns its valid frame prefix and tail status.
    ///
    /// Format errors in the first invalid frame, including wrong magic,
    /// unsupported version, sequence gaps or duplicates, oversized payload
    /// lengths, checksum failures, and truncated headers or payloads, stop the
    /// scan and are reported through [`JournalRead::damaged_tail`]. They do not
    /// prevent the valid prefix from being returned.
    ///
    /// Tail-damage reason codes are `journal_bad_magic`,
    /// `journal_unsupported_version`, `journal_sequence_mismatch`,
    /// `journal_payload_too_large` for an incomplete oversized claim,
    /// `journal_truncated_header`, `journal_truncated_payload`, and
    /// `journal_checksum_mismatch`.
    ///
    /// File-size and record-count limit violations, and complete frames whose
    /// payload exceeds the configured limit, are returned as errors so valid
    /// records are not silently omitted. Their reason codes are
    /// `journal_file_too_large`, `journal_record_limit`, and
    /// `journal_payload_too_large`. No error includes untrusted file contents
    /// or the path.
    ///
    /// # Errors
    ///
    /// Returns a sanitized [`DownloadError`] for I/O failures, an invalid
    /// limit configuration, a file larger than `max_file_bytes`, a complete
    /// frame larger than `max_payload_bytes`, or a valid prefix that reaches
    /// `max_records` while another full frame remains.
    pub fn read_path(&self, path: impl AsRef<Path>) -> Result<JournalRead, DownloadError> {
        let mut file = File::open(path).map_err(DownloadError::from)?;
        scan_file(&mut file, self.limits)
    }
}

/// Appends frames to an existing journal or creates a new one.
///
/// The appender assumes exclusive write access to its path. Callers should
/// coordinate concurrent processes with their download-level lock and should
/// not open the same journal from two appenders at once.
///
/// Appending writes only to the current valid end of the file. If a frame
/// write fails after writing part of the frame, the appender truncates the
/// file back to the previous valid length so the prior prefix remains intact.
/// If that rollback fails, the appender is poisoned and rejects further
/// appends until it is reopened.
pub struct JournalAppender {
    file: File,
    limits: JournalLimits,
    valid_bytes: u64,
    record_count: usize,
    last_sequence: Option<u64>,
    next_sequence: Option<u64>,
    recovered_tail: Option<JournalDamage>,
    poisoned: bool,
}

impl fmt::Debug for JournalAppender {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JournalAppender")
            .field("valid_bytes", &self.valid_bytes)
            .field("record_count", &self.record_count)
            .field("last_sequence", &self.last_sequence)
            .field("next_sequence", &self.next_sequence)
            .field("recovered_tail", &self.recovered_tail)
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

impl JournalAppender {
    /// Opens or creates a journal and recovers its valid prefix.
    ///
    /// If scanning finds a damaged or truncated tail, the file is truncated to
    /// the end of the valid prefix and synchronized before this function
    /// returns. The recovered damage remains available through
    /// [`JournalAppender::recovered_tail`]. Valid frames are never modified.
    ///
    /// # Errors
    ///
    /// Returns a sanitized [`DownloadError`] when limits are invalid, the file
    /// exceeds `max_file_bytes`, another complete valid frame follows a prefix
    /// that already contains `max_records` frames, or opening, scanning,
    /// truncating, synchronizing, or seeking fails.
    pub fn open(path: impl AsRef<Path>, limits: JournalLimits) -> Result<Self, DownloadError> {
        limits.validate()?;

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(DownloadError::from)?;

        let recovered = scan_file(&mut file, limits)?;
        let recovered_tail = recovered.damaged_tail;
        let valid_bytes = recovered.valid_bytes;
        let record_count = recovered.len();
        let last_sequence = recovered.last_sequence();
        let next_sequence = recovered.next_sequence();
        drop(recovered);

        if recovered_tail.is_some() {
            file.set_len(valid_bytes).map_err(DownloadError::from)?;
            file.seek(SeekFrom::Start(valid_bytes))
                .map_err(DownloadError::from)?;
            file.sync_data().map_err(DownloadError::from)?;
        } else {
            file.seek(SeekFrom::Start(valid_bytes))
                .map_err(DownloadError::from)?;
        }

        Ok(Self {
            file,
            limits,
            valid_bytes,
            record_count,
            last_sequence,
            next_sequence,
            recovered_tail,
            poisoned: false,
        })
    }

    /// Returns the limits applied by this appender.
    #[must_use]
    pub const fn limits(&self) -> JournalLimits {
        self.limits
    }

    /// Returns the byte length of the current valid prefix.
    #[must_use]
    pub const fn valid_bytes(&self) -> u64 {
        self.valid_bytes
    }

    /// Returns the number of frames in the current valid prefix.
    #[must_use]
    pub const fn record_count(&self) -> usize {
        self.record_count
    }

    /// Returns the last committed sequence number, if any frame exists.
    #[must_use]
    pub const fn last_sequence(&self) -> Option<u64> {
        self.last_sequence
    }

    /// Returns the sequence number assigned to the next successful append.
    ///
    /// `None` means the last frame already uses [`u64::MAX`]. The value is
    /// `Some(1)` for an empty journal.
    #[must_use]
    pub const fn next_sequence(&self) -> Option<u64> {
        self.next_sequence
    }

    /// Returns the damaged tail discarded while opening this appender, if any.
    #[must_use]
    pub const fn recovered_tail(&self) -> Option<JournalDamage> {
        self.recovered_tail
    }

    /// Returns `true` if an earlier failed write could not be rolled back.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Appends one frame without synchronizing it.
    ///
    /// This method does not synchronize any partial download data. Callers
    /// enforcing durable checkpoint ordering must synchronize their data file
    /// before calling this method, then call [`JournalAppender::sync_data`] or
    /// use [`JournalAppender::append_durable`].
    ///
    /// The new frame is written only after all limits are checked. If an I/O
    /// error interrupts the write, the method attempts to truncate the file to
    /// the previous valid length and leaves the sequence unchanged.
    ///
    /// # Errors
    ///
    /// Returns a sanitized [`DownloadError`] when the payload or resulting file
    /// exceeds configured limits, the record limit is reached, the sequence
    /// space is exhausted, the appender is poisoned, or an I/O or rollback
    /// operation fails.
    pub fn append(&mut self, payload: &[u8]) -> Result<u64, DownloadError> {
        if self.poisoned {
            return Err(storage_poisoned_error());
        }
        self.limits.validate()?;

        if payload.len() > self.limits.max_payload_bytes {
            return Err(payload_too_large_error());
        }
        if self.record_count >= self.limits.max_records {
            return Err(record_limit_error());
        }
        let sequence = self.next_sequence.ok_or_else(sequence_exhausted_error)?;
        let payload_len = u32::try_from(payload.len()).map_err(|_| payload_too_large_error())?;
        let payload_len_u64 =
            u64::try_from(payload.len()).map_err(|_| payload_too_large_error())?;
        let frame_len = header_len_u64()
            .checked_add(payload_len_u64)
            .ok_or_else(file_too_large_error)?;
        let new_valid_bytes = self
            .valid_bytes
            .checked_add(frame_len)
            .ok_or_else(file_too_large_error)?;
        if new_valid_bytes > self.limits.max_file_bytes {
            return Err(file_too_large_error());
        }

        let header = encode_header(sequence, payload_len, payload);
        self.file
            .seek(SeekFrom::Start(self.valid_bytes))
            .map_err(DownloadError::from)?;

        let write_result = self
            .file
            .write_all(&header)
            .and_then(|()| self.file.write_all(payload));
        if let Err(error) = write_result {
            let mapped = DownloadError::from(error);
            if !self.rollback_tail() {
                self.poisoned = true;
            }
            return Err(mapped);
        }

        self.valid_bytes = new_valid_bytes;
        self.record_count = self.record_count.saturating_add(1);
        self.last_sequence = Some(sequence);
        self.next_sequence = sequence.checked_add(1);
        Ok(sequence)
    }

    /// Appends one frame and synchronizes the journal data.
    ///
    /// This is equivalent to [`JournalAppender::append`] followed by
    /// [`JournalAppender::sync_data`]. It does not synchronize the partial data
    /// file referenced by the payload, so callers must still synchronize
    /// downloaded data before calling this method.
    ///
    /// If `sync_data` fails, this method returns an error even though the
    /// frame may already be visible in the journal. Callers may retry
    /// [`JournalAppender::sync_data`] after resolving the underlying storage
    /// failure.
    ///
    /// # Errors
    ///
    /// Returns any error from [`JournalAppender::append`] or
    /// [`JournalAppender::sync_data`].
    pub fn append_durable(&mut self, payload: &[u8]) -> Result<u64, DownloadError> {
        let sequence = self.append(payload)?;
        self.sync_data()?;
        Ok(sequence)
    }

    /// Synchronizes journal data and metadata needed to retrieve it.
    ///
    /// Call this only after the corresponding partial data file has been
    /// synchronized. This module does not synchronize the containing
    /// directory.
    ///
    /// # Errors
    ///
    /// Returns a sanitized storage error when the operating system rejects the
    /// synchronization request.
    pub fn sync_data(&self) -> Result<(), DownloadError> {
        self.file.sync_data().map_err(DownloadError::from)
    }

    fn rollback_tail(&mut self) -> bool {
        let truncated = self.file.set_len(self.valid_bytes).is_ok();
        let positioned = self.file.seek(SeekFrom::Start(self.valid_bytes)).is_ok();
        truncated && positioned
    }
}

fn scan_file(file: &mut File, limits: JournalLimits) -> Result<JournalRead, DownloadError> {
    let file_len = file.metadata().map_err(DownloadError::from)?.len();
    if file_len > limits.max_file_bytes {
        return Err(file_too_large_error());
    }
    file.seek(SeekFrom::Start(0)).map_err(DownloadError::from)?;

    let mut frames = Vec::new();
    let mut offset = 0_u64;
    let mut valid_bytes = 0_u64;
    let max_payload_u64 = u64::try_from(limits.max_payload_bytes).unwrap_or(u64::MAX);

    loop {
        let mut header = [0_u8; JOURNAL_HEADER_LEN];
        match read_part(file, &mut header)? {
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

        match read_part(file, &mut payload)? {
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

        frames.push(JournalFrame { sequence, payload });
        valid_bytes = next_offset;
        offset = next_offset;
    }

    Ok(JournalRead {
        frames,
        valid_bytes,
        damaged_tail: None,
    })
}

fn damaged_result(
    frames: Vec<JournalFrame>,
    valid_bytes: u64,
    offset: u64,
    error: DownloadError,
) -> JournalRead {
    JournalRead {
        frames,
        valid_bytes,
        damaged_tail: Some(JournalDamage { offset, error }),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadPart {
    Complete,
    EndOfFile,
    Truncated,
}

fn read_part(reader: &mut File, buffer: &mut [u8]) -> Result<ReadPart, DownloadError> {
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

fn encode_header(sequence: u64, payload_len: u32, payload: &[u8]) -> [u8; JOURNAL_HEADER_LEN] {
    let mut header = [0_u8; JOURNAL_HEADER_LEN];
    header[..JOURNAL_MAGIC.len()].copy_from_slice(&JOURNAL_MAGIC);
    header[VERSION_OFFSET..SEQUENCE_OFFSET].copy_from_slice(&JOURNAL_FORMAT_VERSION.to_le_bytes());
    header[SEQUENCE_OFFSET..PAYLOAD_LEN_OFFSET].copy_from_slice(&sequence.to_le_bytes());
    header[PAYLOAD_LEN_OFFSET..CHECKSUM_OFFSET].copy_from_slice(&payload_len.to_le_bytes());

    let checksum = frame_checksum(&header[..CHECKSUM_INPUT_LEN], payload);
    header[CHECKSUM_OFFSET..JOURNAL_HEADER_LEN].copy_from_slice(checksum.as_bytes());
    header
}

fn frame_checksum(header_prefix: &[u8], payload: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(header_prefix);
    hasher.update(payload);
    hasher.finalize()
}

fn header_len_u64() -> u64 {
    u64::try_from(JOURNAL_HEADER_LEN).unwrap_or(u64::MAX)
}

fn invalid_limits_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, "journal_invalid_limits")
}

fn file_too_large_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, "journal_file_too_large")
}

fn record_limit_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, "journal_record_limit")
}

fn payload_too_large_error() -> DownloadError {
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

fn sequence_exhausted_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Conflict, "journal_sequence_exhausted")
}

fn storage_poisoned_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Storage, "journal_storage_poisoned")
}

fn allocation_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Internal, "journal_allocation_failed")
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new() -> Self {
            let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("downpour-journal-test-{}-{id}", std::process::id()));
            if path.exists() {
                fs::remove_dir_all(&path).expect("remove stale test directory");
            }
            fs::create_dir_all(&path).expect("create test directory");
            Self { path }
        }

        fn join(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn small_limits() -> JournalLimits {
        JournalLimits {
            max_payload_bytes: 1024,
            max_file_bytes: 16 * 1024,
            max_records: 64,
        }
    }

    fn create_journal(path: &Path, payloads: &[&[u8]]) {
        let mut appender =
            JournalAppender::open(path, small_limits()).expect("open journal for seeding");
        for payload in payloads {
            appender.append(payload).expect("append seed frame");
        }
        appender.sync_data().expect("sync seeded journal");
    }

    fn error_pair(error: DownloadError) -> (DownloadErrorKind, &'static str) {
        (error.kind(), error.reason_code())
    }

    fn frame_ends(payload_lengths: &[usize]) -> Vec<u64> {
        let mut total = 0_u64;
        let mut ends = Vec::new();
        for payload_len in payload_lengths {
            let frame_len = u64::try_from(JOURNAL_HEADER_LEN + payload_len)
                .expect("test frame length fits u64");
            total = total
                .checked_add(frame_len)
                .expect("test journal size fits u64");
            ends.push(total);
        }
        ends
    }

    #[test]
    fn empty_journal_is_clean_and_starts_at_sequence_one() {
        let dir = TestDir::new();
        let path = dir.join("empty.journal");
        fs::write(&path, []).expect("create empty file");

        let reader = JournalReader::with_default_limits();
        let scan = reader.read_path(&path).expect("read empty journal");
        assert!(scan.is_empty());
        assert_eq!(scan.valid_bytes(), 0);
        assert!(!scan.has_damaged_tail());
        assert_eq!(scan.last_sequence(), None);
        assert_eq!(scan.next_sequence(), Some(1));

        let appender = JournalAppender::open(&path, small_limits()).expect("open empty journal");
        assert_eq!(appender.record_count(), 0);
        assert_eq!(appender.valid_bytes(), 0);
        assert_eq!(appender.last_sequence(), None);
        assert_eq!(appender.next_sequence(), Some(1));
        assert_eq!(appender.recovered_tail(), None);
    }

    #[test]
    fn layout_is_exact_little_endian_with_blake3_header_and_payload() {
        let dir = TestDir::new();
        let path = dir.join("layout.journal");
        let payload = b"opaque-checkpoint";
        let mut appender = JournalAppender::open(&path, small_limits()).expect("open journal");
        let sequence = appender.append(payload).expect("append frame");
        appender.sync_data().expect("sync frame");
        assert_eq!(sequence, 1);

        let raw = fs::read(&path).expect("read raw journal");
        assert_eq!(&raw[..8], b"DPJRNL\0\0");
        assert_eq!(u16::from_le_bytes([raw[8], raw[9]]), 1);
        assert_eq!(
            u64::from_le_bytes(raw[10..18].try_into().expect("sequence bytes")),
            1
        );
        assert_eq!(
            u32::from_le_bytes(raw[18..22].try_into().expect("length bytes")),
            u32::try_from(payload.len()).expect("payload length fits u32")
        );
        let mut hasher = blake3::Hasher::new();
        hasher.update(&raw[..22]);
        hasher.update(payload);
        assert_eq!(&raw[22..54], hasher.finalize().as_bytes());
        assert_eq!(&raw[54..], payload);
        assert_eq!(raw.len(), JOURNAL_HEADER_LEN + payload.len());
        assert_eq!(JOURNAL_CHECKSUM_LEN, 32);
    }

    #[test]
    fn multiple_frames_round_trip_including_zero_length_payload() {
        let dir = TestDir::new();
        let path = dir.join("round-trip.journal");
        let payloads: [&[u8]; 4] = [b"first", b"", b"third payload", &[0, 1, 2, 255]];
        create_journal(&path, &payloads);

        let scan = JournalReader::with_default_limits()
            .read_path(&path)
            .expect("read journal");
        assert!(!scan.has_damaged_tail());
        assert_eq!(scan.len(), payloads.len());
        for (index, (frame, expected)) in scan.frames().iter().zip(payloads).enumerate() {
            assert_eq!(
                frame.sequence(),
                u64::try_from(index + 1).expect("index fits u64")
            );
            assert_eq!(frame.payload(), expected);
        }
        assert_eq!(
            scan.valid_bytes(),
            fs::metadata(&path).expect("journal metadata").len()
        );
        assert_eq!(
            scan.last_sequence(),
            Some(u64::try_from(payloads.len()).expect("count fits u64"))
        );
        assert_eq!(
            scan.next_sequence(),
            Some(u64::try_from(payloads.len() + 1).expect("count fits u64"))
        );
    }

    #[test]
    fn append_reopen_preserves_sequence_continuity() {
        let dir = TestDir::new();
        let path = dir.join("continuity.journal");

        {
            let mut appender =
                JournalAppender::open(&path, small_limits()).expect("open first appender");
            assert_eq!(appender.append(b"one").expect("first append"), 1);
        }
        {
            let mut appender =
                JournalAppender::open(&path, small_limits()).expect("reopen appender");
            assert_eq!(appender.last_sequence(), Some(1));
            assert_eq!(appender.next_sequence(), Some(2));
            assert_eq!(appender.recovered_tail(), None);
            assert_eq!(appender.append(b"two").expect("second append"), 2);
            assert_eq!(appender.append(b"three").expect("third append"), 3);
        }
        {
            let mut appender = JournalAppender::open(&path, small_limits()).expect("reopen again");
            assert_eq!(appender.last_sequence(), Some(3));
            assert_eq!(appender.next_sequence(), Some(4));
            assert_eq!(appender.append_durable(b"four").expect("fourth append"), 4);
        }

        let scan = JournalReader::new(small_limits())
            .expect("build reader")
            .read_path(&path)
            .expect("read continuous journal");
        let payloads: Vec<&[u8]> = scan.frames().iter().map(JournalFrame::payload).collect();
        assert_eq!(payloads, vec![b"one".as_slice(), b"two", b"three", b"four"]);
        assert!(!scan.has_damaged_tail());
    }

    #[test]
    fn truncated_tail_recovers_at_every_byte_boundary() {
        let dir = TestDir::new();
        let path = dir.join("boundaries.journal");
        let payloads: [&[u8]; 3] = [b"alpha", b"", b"gamma-tail-data"];
        create_journal(&path, &payloads);
        let complete = fs::read(&path).expect("read complete journal");
        let lengths: Vec<usize> = payloads.iter().map(|payload| payload.len()).collect();
        let ends = frame_ends(&lengths);
        let reader = JournalReader::new(small_limits()).expect("build reader");

        for cut in 0..complete.len() {
            fs::write(&path, &complete[..cut]).expect("write truncated journal");
            let cut_u64 = u64::try_from(cut).expect("cut fits u64");
            let complete_frames = ends.iter().filter(|end| **end <= cut_u64).count();
            let valid_bytes = if complete_frames == 0 {
                0
            } else {
                ends[complete_frames - 1]
            };

            let scan = reader.read_path(&path).expect("scan truncated journal");
            assert_eq!(scan.len(), complete_frames, "cut at byte {cut}");
            assert_eq!(scan.valid_bytes(), valid_bytes, "cut at byte {cut}");
            assert_eq!(
                scan.has_damaged_tail(),
                cut_u64 > valid_bytes,
                "cut at byte {cut}"
            );
            for (index, frame) in scan.frames().iter().enumerate() {
                assert_eq!(frame.payload(), payloads[index]);
            }

            let appender =
                JournalAppender::open(&path, small_limits()).expect("recover truncated journal");
            assert_eq!(appender.record_count(), complete_frames);
            assert_eq!(appender.valid_bytes(), valid_bytes);
            assert_eq!(
                appender.next_sequence(),
                Some(u64::try_from(complete_frames + 1).expect("frame count fits u64"))
            );
            assert_eq!(
                fs::metadata(&path).expect("recovered metadata").len(),
                valid_bytes,
                "recovery must truncate cut at byte {cut} back to the valid prefix"
            );
        }
    }

    #[test]
    fn bad_magic_version_checksum_and_sequence_have_sanitized_errors() {
        let dir = TestDir::new();
        let path = dir.join("corrupt.journal");
        let secret = b"https://secret.invalid/path?token=top-secret";
        create_journal(&path, &[secret]);
        let valid = fs::read(&path).expect("read valid journal");
        let reader = JournalReader::new(small_limits()).expect("build reader");

        let mut bad_magic = valid.clone();
        bad_magic[..8].copy_from_slice(b"NOTMAGIC");
        fs::write(&path, &bad_magic).expect("write bad magic");
        let scan = reader.read_path(&path).expect("scan bad magic");
        assert!(scan.is_empty());
        let damage = scan.damaged_tail().expect("bad magic damage");
        assert_eq!(damage.offset(), 0);
        assert_eq!(
            error_pair(damage.error()),
            (DownloadErrorKind::Integrity, "journal_bad_magic")
        );
        let message = damage.error().to_string();
        assert_eq!(message, "integrity: journal_bad_magic");
        assert!(!message.contains("NOTMAGIC"));
        assert!(!message.contains("secret.invalid"));
        assert!(!message.contains("top-secret"));

        let mut bad_version = valid.clone();
        bad_version[8..10].copy_from_slice(&2_u16.to_le_bytes());
        fs::write(&path, &bad_version).expect("write bad version");
        let scan = reader.read_path(&path).expect("scan bad version");
        assert_eq!(
            error_pair(scan.damaged_tail_error().expect("version damage")),
            (DownloadErrorKind::Integrity, "journal_unsupported_version")
        );

        let mut bad_checksum = valid.clone();
        bad_checksum[22] ^= 0x80;
        fs::write(&path, &bad_checksum).expect("write bad checksum");
        let scan = reader.read_path(&path).expect("scan bad checksum");
        assert_eq!(
            error_pair(scan.damaged_tail_error().expect("checksum damage")),
            (DownloadErrorKind::Integrity, "journal_checksum_mismatch")
        );
        assert_eq!(scan.damaged_tail().expect("damage").offset(), 0);

        let mut bad_payload = valid;
        let last = bad_payload.last_mut().expect("payload byte exists");
        *last ^= 0x01;
        fs::write(&path, &bad_payload).expect("write bad payload");
        let scan = reader.read_path(&path).expect("scan bad payload");
        assert_eq!(
            error_pair(scan.damaged_tail_error().expect("payload damage")),
            (DownloadErrorKind::Integrity, "journal_checksum_mismatch")
        );

        let bad_sequence_frame = encode_header(2, 3, b"abc");
        let mut sequence_gap = Vec::new();
        sequence_gap.extend_from_slice(&bad_sequence_frame);
        sequence_gap.extend_from_slice(b"abc");
        fs::write(&path, &sequence_gap).expect("write sequence gap");
        let scan = reader.read_path(&path).expect("scan sequence gap");
        assert_eq!(
            error_pair(scan.damaged_tail_error().expect("sequence damage")),
            (DownloadErrorKind::Integrity, "journal_sequence_mismatch")
        );
    }

    #[test]
    fn oversized_payload_length_is_rejected_without_allocating() {
        let dir = TestDir::new();
        let path = dir.join("oversized.journal");
        let limits = JournalLimits {
            max_payload_bytes: 8,
            max_file_bytes: 4096,
            max_records: 8,
        };

        let mut raw = Vec::new();
        raw.extend_from_slice(&encode_header(1, 4, b"good"));
        raw.extend_from_slice(b"good");
        let first_len = raw.len();

        let mut oversized_header = encode_header(2, 0, b"");
        oversized_header[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
        raw.extend_from_slice(&oversized_header);
        raw.extend_from_slice(b"this tail is intentionally not a complete frame");
        fs::write(&path, &raw).expect("write oversized frame");

        let reader = JournalReader::new(limits).expect("build reader");
        let scan = reader.read_path(&path).expect("scan oversized frame");
        assert_eq!(scan.len(), 1);
        assert_eq!(
            scan.valid_bytes(),
            u64::try_from(first_len).expect("length fits u64")
        );
        assert_eq!(
            error_pair(scan.damaged_tail_error().expect("length damage")),
            (DownloadErrorKind::Validation, "journal_payload_too_large")
        );
        assert_eq!(
            scan.damaged_tail().expect("damage").offset(),
            scan.valid_bytes()
        );

        let mut appender = JournalAppender::open(&path, limits).expect("recover journal");
        assert_eq!(appender.record_count(), 1);
        assert_eq!(appender.next_sequence(), Some(2));
        assert_eq!(
            fs::metadata(&path).expect("recovered metadata").len(),
            scan.valid_bytes()
        );
        let error = appender
            .append(&[0_u8; 9])
            .expect_err("oversized append must fail");
        assert_eq!(
            error_pair(error),
            (DownloadErrorKind::Validation, "journal_payload_too_large")
        );
        assert_eq!(appender.record_count(), 1);
        assert_eq!(appender.next_sequence(), Some(2));

        let complete_path = dir.join("complete-oversized.journal");
        let mut complete = Vec::new();
        complete.extend_from_slice(&encode_header(1, 4, b"good"));
        complete.extend_from_slice(b"good");
        complete.extend_from_slice(&encode_header(2, 9, b"123456789"));
        complete.extend_from_slice(b"123456789");
        fs::write(&complete_path, &complete).expect("write complete oversized frame");

        let error = reader
            .read_path(&complete_path)
            .expect_err("complete oversized frame must be a hard limit error");
        assert_eq!(
            error_pair(error),
            (DownloadErrorKind::Validation, "journal_payload_too_large")
        );
        let error = JournalAppender::open(&complete_path, limits)
            .expect_err("recovery must not discard a complete oversized frame");
        assert_eq!(error.reason_code(), "journal_payload_too_large");
        assert_eq!(
            fs::read(&complete_path).expect("complete oversized file preserved"),
            complete
        );
    }

    #[test]
    fn file_and_record_limits_are_enforced_without_truncating_valid_frames() {
        let dir = TestDir::new();
        let path = dir.join("limits.journal");
        create_journal(&path, &[b"one", b"two", b"three"]);
        let original = fs::read(&path).expect("read limited journal");

        let record_limits = JournalLimits {
            max_payload_bytes: 1024,
            max_file_bytes: 16 * 1024,
            max_records: 2,
        };
        let error = JournalReader::new(record_limits)
            .expect("build record-limited reader")
            .read_path(&path)
            .expect_err("record limit must fail");
        assert_eq!(
            error_pair(error),
            (DownloadErrorKind::Validation, "journal_record_limit")
        );
        let error =
            JournalAppender::open(&path, record_limits).expect_err("record-limited open must fail");
        assert_eq!(error.reason_code(), "journal_record_limit");
        assert_eq!(fs::read(&path).expect("file unchanged"), original);

        let file_limits = JournalLimits {
            max_payload_bytes: 1024,
            max_file_bytes: u64::try_from(original.len() - 1).expect("length fits u64"),
            max_records: 64,
        };
        assert!(file_limits.max_file_bytes >= u64::try_from(JOURNAL_HEADER_LEN).unwrap());
        let error = JournalReader::new(file_limits)
            .expect("build file-limited reader")
            .read_path(&path)
            .expect_err("file limit must fail");
        assert_eq!(
            error_pair(error),
            (DownloadErrorKind::Validation, "journal_file_too_large")
        );
        let error =
            JournalAppender::open(&path, file_limits).expect_err("file-limited open must fail");
        assert_eq!(error.reason_code(), "journal_file_too_large");
        assert_eq!(fs::read(&path).expect("file unchanged"), original);

        let append_path = dir.join("append-limit.journal");
        let append_limits = JournalLimits {
            max_payload_bytes: 16,
            max_file_bytes: u64::try_from(JOURNAL_HEADER_LEN + 4).expect("size fits u64"),
            max_records: 4,
        };
        let mut appender = JournalAppender::open(&append_path, append_limits).expect("open new");
        assert_eq!(appender.append(b"1234").expect("fit exact size limit"), 1);
        let before = fs::read(&append_path).expect("read journal at limit");
        let error = appender
            .append(b"")
            .expect_err("another frame must exceed file limit");
        assert_eq!(
            error_pair(error),
            (DownloadErrorKind::Validation, "journal_file_too_large")
        );
        assert_eq!(appender.next_sequence(), Some(2));
        assert_eq!(fs::read(&append_path).expect("unchanged at limit"), before);
    }

    #[test]
    fn invalid_and_hard_limits_are_rejected() {
        let invalid = [
            JournalLimits {
                max_payload_bytes: 0,
                ..JournalLimits::default()
            },
            JournalLimits {
                max_payload_bytes: HARD_MAX_PAYLOAD_BYTES + 1,
                ..JournalLimits::default()
            },
            JournalLimits {
                max_file_bytes: 0,
                ..JournalLimits::default()
            },
            JournalLimits {
                max_file_bytes: HARD_MAX_FILE_BYTES + 1,
                ..JournalLimits::default()
            },
            JournalLimits {
                max_records: 0,
                ..JournalLimits::default()
            },
            JournalLimits {
                max_records: HARD_MAX_RECORDS + 1,
                ..JournalLimits::default()
            },
        ];

        for limits in invalid {
            let error = limits.validate().expect_err("limits must be rejected");
            assert_eq!(
                error_pair(error),
                (DownloadErrorKind::Validation, "journal_invalid_limits")
            );
            assert_eq!(
                JournalReader::new(limits)
                    .expect_err("reader must reject limits")
                    .reason_code(),
                "journal_invalid_limits"
            );
        }
    }

    #[test]
    fn append_durable_and_explicit_sync_paths_round_trip() {
        let dir = TestDir::new();
        let path = dir.join("durable.journal");
        let mut appender =
            JournalAppender::open(&path, small_limits()).expect("open durable journal");

        assert_eq!(
            appender.append_durable(b"durable").expect("durable append"),
            1
        );
        assert_eq!(appender.append(b"synced later").expect("plain append"), 2);
        appender.sync_data().expect("explicit data sync");
        assert_eq!(appender.append_durable(b"").expect("durable empty"), 3);
        drop(appender);

        let scan = JournalReader::new(small_limits())
            .expect("build reader")
            .read_path(&path)
            .expect("read durable journal");
        assert!(!scan.has_damaged_tail());
        assert_eq!(
            scan.frames()
                .iter()
                .map(JournalFrame::payload)
                .collect::<Vec<_>>(),
            vec![b"durable".as_slice(), b"synced later", b""]
        );
    }

    #[test]
    fn reopen_discards_only_damaged_tail_and_continues_sequence() {
        let dir = TestDir::new();
        let path = dir.join("recover-tail.journal");
        create_journal(&path, &[b"first", b"second"]);
        let mut raw = fs::read(&path).expect("read valid journal");
        let valid_len = raw.len();
        raw.extend_from_slice(
            b"not a valid frame tail; this deliberately fills a complete header plus extra bytes",
        );
        fs::write(&path, &raw).expect("append damaged tail");

        let capped_limits = JournalLimits {
            max_records: 2,
            ..small_limits()
        };
        let capped_scan = JournalReader::new(capped_limits)
            .expect("build capped reader")
            .read_path(&path)
            .expect("damaged tail after record cap is recoverable");
        assert_eq!(capped_scan.len(), 2);
        assert_eq!(
            error_pair(capped_scan.damaged_tail_error().expect("tail damage")),
            (DownloadErrorKind::Integrity, "journal_bad_magic")
        );

        let mut appender = JournalAppender::open(&path, small_limits()).expect("recover journal");
        assert_eq!(appender.record_count(), 2);
        assert_eq!(
            appender.valid_bytes(),
            u64::try_from(valid_len).expect("length fits u64")
        );
        assert_eq!(appender.next_sequence(), Some(3));
        let damage = appender.recovered_tail().expect("recovered damage");
        assert_eq!(
            error_pair(damage.error()),
            (DownloadErrorKind::Integrity, "journal_bad_magic")
        );
        assert_eq!(
            damage.offset(),
            u64::try_from(valid_len).expect("offset fits u64")
        );
        assert_eq!(
            fs::metadata(&path).expect("recovered metadata").len(),
            appender.valid_bytes()
        );

        assert_eq!(appender.append(b"third").expect("append after recovery"), 3);
        drop(appender);

        let scan = JournalReader::new(small_limits())
            .expect("build reader")
            .read_path(&path)
            .expect("read recovered journal");
        assert!(!scan.has_damaged_tail());
        assert_eq!(
            scan.frames()
                .iter()
                .map(JournalFrame::payload)
                .collect::<Vec<_>>(),
            vec![b"first".as_slice(), b"second", b"third"]
        );
    }

    #[test]
    fn frame_constructor_and_debug_do_not_echo_payload() {
        let sequence_error =
            JournalFrame::new(0, Vec::new()).expect_err("zero sequence must be rejected");
        assert_eq!(
            error_pair(sequence_error),
            (DownloadErrorKind::Input, "journal_invalid_sequence")
        );

        let oversized = vec![0_u8; HARD_MAX_PAYLOAD_BYTES + 1];
        let size_error =
            JournalFrame::new(1, oversized).expect_err("oversized frame must be rejected");
        assert_eq!(
            error_pair(size_error),
            (DownloadErrorKind::Validation, "journal_payload_too_large")
        );

        let frame = JournalFrame::new(7, b"top-secret-payload".to_vec()).expect("valid frame");
        assert_eq!(frame.sequence(), 7);
        assert_eq!(frame.payload(), b"top-secret-payload");
        assert_eq!(frame.clone().into_payload(), b"top-secret-payload");
        let debug = format!("{frame:?}");
        assert!(debug.contains("sequence: 7"));
        assert!(debug.contains("payload_len: 18"));
        assert!(!debug.contains("top-secret-payload"));
    }

    #[test]
    fn damaged_tail_errors_are_sanitized_without_path_or_payload_echo() {
        let dir = TestDir::new();
        let path = dir.join("private-name-token-123.journal");
        let payload = b"private payload with token=abc123";
        create_journal(&path, &[payload]);
        let mut raw = fs::read(&path).expect("read journal");
        raw.truncate(raw.len() - 1);
        fs::write(&path, &raw).expect("write truncated payload");

        let scan = JournalReader::new(small_limits())
            .expect("build reader")
            .read_path(&path)
            .expect("scan truncated payload");
        let damage = scan.damaged_tail().expect("damage details");
        let rendered = format!("{damage:?} {error}", error = damage.error());
        assert_eq!(
            error_pair(damage.error()),
            (DownloadErrorKind::Integrity, "journal_truncated_payload")
        );
        assert!(!rendered.contains("private-name-token-123"));
        assert!(!rendered.contains("abc123"));
        assert!(!rendered.contains("private payload"));
        assert!(damage.error().source().is_none());
    }
}
