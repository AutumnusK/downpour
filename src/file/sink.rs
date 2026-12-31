//! Positioned partial-file writes and durable commit.

use std::fmt;
use std::fs::{self, File};
use std::io;
use std::ops::Range;
use std::path::Path;

use super::lock::{PartFileLock, lock_part_file};
use crate::config::DurabilityPolicy;
use crate::error::{DownloadError, DownloadErrorKind};

#[cfg(unix)]
use std::os::unix::fs::FileExt as _;
#[cfg(windows)]
use std::os::windows::fs::FileExt as _;

#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

fn validation_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, reason_code)
}

fn storage_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Storage, reason_code)
}

fn destination_exists_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Conflict, "destination_exists")
}

fn zero_progress_error() -> DownloadError {
    storage_error("zero_progress_write")
}

fn invalid_write_count_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Internal, "invalid_write_count")
}

fn directory_sync_failed_error() -> DownloadError {
    storage_error("directory_sync_failed")
}

/// Controls how publication handles an existing destination.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CommitPolicy {
    /// Reject an existing destination with
    /// [`DownloadErrorKind::Conflict`] and reason code `destination_exists`.
    ///
    /// The part file is preserved and the destination is not modified.
    /// Publication uses an atomic hard-link creation followed by removal of
    /// the part path, so this policy never replaces a destination that appears
    /// concurrently. The part path and destination must be on the same
    /// filesystem, and the filesystem must support hard links.
    #[default]
    RefuseOverwrite,
    /// Replace an existing destination with the committed part file.
    ///
    /// Replacement uses the platform's atomic rename operation when the part
    /// file and destination are on the same volume. The caller opts into
    /// replacing the destination explicitly.
    ReplaceExisting,
}

/// An exclusively locked partial file that supports positioned writes.
///
/// Opening a sink acquires the sidecar lock through [`lock_part_file`] and then
/// opens the `.part` data file without truncating it. Existing bytes are
/// therefore preserved across recovery attempts. The sink never preallocates
/// the full resource and does not run a disk-space preflight; callers should
/// use the separate planning and [`SpaceProbe`](super::space::SpaceProbe) APIs
/// before starting a transfer.
///
/// All writes are positional and operate directly on one file handle. Multiple
/// calls to [`write_at`](Self::write_at) may therefore run concurrently without
/// sharing a seek cursor. Dropping the sink without committing closes the data
/// handle, preserves the `.part` file, and releases the sidecar lock.
pub struct PartFileSink {
    lock: PartFileLock,
    file: File,
    total_size: u64,
    durability: DurabilityPolicy,
}

impl fmt::Debug for PartFileSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PartFileSink")
            .field("locked", &true)
            .field("total_size", &self.total_size)
            .field("durability", &self.durability)
            .finish_non_exhaustive()
    }
}

impl PartFileSink {
    /// Acquires the sidecar lock and opens or creates the partial data file.
    ///
    /// The data file is opened for reading and writing with creation enabled
    /// and truncation disabled. No bytes are written or reserved by this
    /// constructor. If either the lock or the data file cannot be opened, no
    /// existing partial data is modified.
    ///
    /// `total_size` is the logical length of the completed resource. It bounds
    /// every positional write and must equal the physical file length at
    /// commit time.
    ///
    /// `durability` controls whether [`commit_with_policy`](Self::commit_with_policy) performs explicit
    /// file and directory synchronization. Explicit calls to
    /// [`sync_data`](Self::sync_data) and [`sync_all`](Self::sync_all) always
    /// synchronize the file regardless of this policy.
    ///
    /// # Errors
    ///
    /// Returns a sanitized [`DownloadError`] when the sidecar cannot be locked,
    /// the data file cannot be opened, or another process holds the lock
    /// (`conflict: part_locked`).
    pub fn open(
        part_path: &Path,
        total_size: u64,
        durability: DurabilityPolicy,
    ) -> Result<Self, DownloadError> {
        let lock = lock_part_file(part_path)?;
        let file = lock.open_part_file()?;

        Ok(Self {
            lock,
            file,
            total_size,
            durability,
        })
    }

    /// Returns the path of the partial data file protected by this sink.
    #[cfg(test)]
    #[must_use]
    pub fn part_path(&self) -> &Path {
        self.lock.part_path()
    }

    /// Returns the expected complete length of the resource.
    #[cfg(test)]
    #[must_use]
    pub const fn total_size(&self) -> u64 {
        self.total_size
    }

    /// Returns the durability policy used by [`commit_with_policy`](Self::commit_with_policy).
    #[cfg(test)]
    #[must_use]
    pub const fn durability(&self) -> DurabilityPolicy {
        self.durability
    }

    /// Returns the current physical length of the partial file.
    ///
    /// The length may be shorter than [`total_size`](Self::total_size) while a
    /// download is in progress. It can exceed `total_size` for a stale or
    /// malformed partial file; such a file is rejected at commit time.
    ///
    /// # Errors
    ///
    /// Returns a sanitized [`DownloadError`] when file metadata cannot be read.
    pub fn len(&self) -> Result<u64, DownloadError> {
        self.file
            .metadata()
            .map(|metadata| metadata.len())
            .map_err(DownloadError::from)
    }

    /// Validates a half-open byte range against the expected resource length.
    ///
    /// Returns `offset..offset + length` when the range fits within
    /// [`total_size`](Self::total_size).
    ///
    /// # Errors
    ///
    /// Returns [`DownloadErrorKind::Validation`] with reason code
    /// `range_overflow` when `offset + length` exceeds `u64::MAX`, or
    /// `range_out_of_bounds` when the range ends past `total_size`.
    pub fn checked_bounds(&self, offset: u64, length: u64) -> Result<Range<u64>, DownloadError> {
        let end = offset
            .checked_add(length)
            .ok_or_else(|| validation_error("range_overflow"))?;

        if end > self.total_size {
            return Err(validation_error("range_out_of_bounds"));
        }

        Ok(offset..end)
    }

    /// Explicitly changes the physical length of the partial file.
    ///
    /// This method is never called by [`open`](Self::open) or
    /// [`commit_with_policy`](Self::commit_with_policy). Callers may use it to truncate stale data or
    /// to opt into an explicitly sized partial file. Extending the file with
    /// `set_len` does not mean the extended bytes contain downloaded data.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadErrorKind::Validation`] with reason code
    /// `length_out_of_bounds` when `length` exceeds
    /// [`total_size`](Self::total_size), or a sanitized I/O error when the
    /// operating system rejects the length change.
    pub fn set_len(&self, length: u64) -> Result<(), DownloadError> {
        if length > self.total_size {
            return Err(validation_error("length_out_of_bounds"));
        }

        self.file.set_len(length).map_err(DownloadError::from)
    }

    /// Writes all bytes in `data` at `offset` using positioned I/O.
    ///
    /// The range `offset..offset + data.len()` is checked against
    /// [`total_size`](Self::total_size) before any write occurs. Short writes
    /// are retried from the first unwritten byte. Interrupted writes are
    /// retried as well. A write that makes no progress is rejected instead of
    /// spinning forever.
    ///
    /// The method takes `&self` and does not use a shared seek cursor, so
    /// concurrent calls on non-overlapping ranges are supported by the same
    /// handle. Callers remain responsible for not issuing overlapping writes
    /// with conflicting data.
    ///
    /// # Errors
    ///
    /// Returns a sanitized [`DownloadError`] for an invalid or overflowing
    /// range, a zero-progress write (`storage: zero_progress_write`), or an I/O
    /// failure.
    pub fn write_at(&self, offset: u64, data: &[u8]) -> Result<(), DownloadError> {
        let length =
            u64::try_from(data.len()).map_err(|_| validation_error("buffer_length_overflow"))?;
        let bounds = self.checked_bounds(offset, length)?;

        write_all_positioned(bounds.start, data, |position, remaining| {
            positioned_write(&self.file, position, remaining)
        })
    }

    /// Synchronizes file data without requiring every metadata update.
    ///
    /// This explicit operation always requests `sync_data` from the operating
    /// system, including when the sink was opened with
    /// [`DurabilityPolicy::Relaxed`]. Callers can use it before appending a
    /// journal record to establish write-before-journal ordering.
    ///
    /// # Errors
    ///
    /// Returns a sanitized [`DownloadError`] when synchronization fails.
    pub fn sync_data(&self) -> Result<(), DownloadError> {
        self.file.sync_data().map_err(DownloadError::from)
    }

    /// Synchronizes file data and metadata.
    ///
    /// This explicit operation always requests `sync_all` from the operating
    /// system, including when the sink was opened with
    /// [`DurabilityPolicy::Relaxed`].
    ///
    /// # Errors
    ///
    /// Returns a sanitized [`DownloadError`] when synchronization fails.
    #[cfg(test)]
    pub fn sync_all(&self) -> Result<(), DownloadError> {
        self.file.sync_all().map_err(DownloadError::from)
    }

    /// Commits the partial file while refusing to overwrite an existing path.
    ///
    /// This is equivalent to
    /// [`commit_with_policy`](Self::commit_with_policy) using
    /// [`CommitPolicy::RefuseOverwrite`].
    ///
    /// # Errors
    ///
    /// Returns a sanitized [`DownloadError`] when validation, synchronization,
    /// publication, or a durable directory barrier fails.
    #[cfg(test)]
    pub fn commit(self, final_path: &Path) -> Result<(), DownloadError> {
        self.commit_with_policy(final_path, CommitPolicy::RefuseOverwrite)
    }

    /// Commits the partial file to `final_path` using `policy`.
    ///
    /// Before publication, the sink verifies that the physical `.part` length
    /// equals its expected `total_size`. Length verification does not prove
    /// that every byte range was written or that the content is correct;
    /// callers must run content verification before committing.
    ///
    /// With [`DurabilityPolicy::Durable`], commit performs this sequence:
    ///
    /// 1. verify the part length;
    /// 2. call `sync_all` on the part file;
    /// 3. close the data handle;
    /// 4. atomically publish the complete part file at `final_path`;
    /// 5. synchronize the destination's parent directory, and the part file's
    ///    parent directory as well when the two directories differ.
    ///
    /// [`CommitPolicy::ReplaceExisting`] publishes with an atomic rename.
    /// [`CommitPolicy::RefuseOverwrite`] creates a hard link at `final_path`
    /// and then removes the part path; creating the link fails without
    /// modifying an existing destination, including one created concurrently.
    ///
    /// With [`DurabilityPolicy::Relaxed`], the length and destination policy
    /// are still checked, but explicit file and directory synchronization is
    /// skipped. Atomic publication visibility is retained, while power-loss
    /// durability is not guaranteed.
    ///
    /// The sidecar lock remains held while the data handle is closed, through
    /// publication, and through the directory barriers. If a directory barrier
    /// fails after publication, this method returns an error and the complete
    /// file remains at `final_path`; it is not moved back to the `.part` path.
    ///
    /// If removing the original `.part` link fails after a no-overwrite hard
    /// link has been published, this method returns an error while the complete
    /// file remains at both paths. Use [`CommitPolicy::ReplaceExisting`] when
    /// hard links are unavailable and replacement is acceptable.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadErrorKind::Conflict`] with reason code
    /// `destination_exists` when overwriting is refused, or a sanitized storage
    /// error when the part file is incomplete, synchronization fails,
    /// publication fails, or no reliable directory barrier is available.
    pub fn commit_with_policy(
        self,
        final_path: &Path,
        policy: CommitPolicy,
    ) -> Result<(), DownloadError> {
        self.commit_inner(final_path, policy, || Ok(()))
    }

    fn commit_inner<F>(
        self,
        final_path: &Path,
        policy: CommitPolicy,
        after_publish: F,
    ) -> Result<(), DownloadError>
    where
        F: FnOnce() -> Result<(), DownloadError>,
    {
        if self.lock.part_path() == final_path {
            return Err(validation_error("destination_same_as_part"));
        }

        let Self {
            lock,
            file,
            total_size,
            durability,
        } = self;
        let part_path = lock.part_path().to_path_buf();

        if policy == CommitPolicy::RefuseOverwrite {
            ensure_destination_absent(final_path)?;
        }

        verify_file_length(&file, total_size)?;

        if durability == DurabilityPolicy::Durable {
            file.sync_all().map_err(DownloadError::from)?;
        }

        // Close the data handle before publication so Windows does not retain
        // a live data-file handle across the directory-entry update.
        drop(file);

        match policy {
            CommitPolicy::RefuseOverwrite => {
                publish_without_overwrite(&part_path, final_path)?;
            }
            CommitPolicy::ReplaceExisting => {
                fs::rename(&part_path, final_path).map_err(DownloadError::from)?;
            }
        }
        after_publish()?;

        if durability == DurabilityPolicy::Durable {
            sync_parent_directories(&part_path, final_path)?;
        }

        // Keep the sidecar lock alive through publication and directory
        // barriers, then release it only after every durable step succeeds.
        drop(lock);
        Ok(())
    }
}

fn verify_file_length(file: &File, total_size: u64) -> Result<(), DownloadError> {
    let metadata = file.metadata().map_err(DownloadError::from)?;
    if !metadata.is_file() {
        return Err(storage_error("part_not_regular_file"));
    }
    if metadata.len() != total_size {
        return Err(storage_error("part_length_mismatch"));
    }
    Ok(())
}

fn ensure_destination_absent(final_path: &Path) -> Result<(), DownloadError> {
    match fs::symlink_metadata(final_path) {
        Ok(_) => Err(destination_exists_error()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(DownloadError::from(error)),
    }
}

fn publish_without_overwrite(part_path: &Path, final_path: &Path) -> Result<(), DownloadError> {
    match fs::hard_link(part_path, final_path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(destination_exists_error());
        }
        Err(error) => return Err(DownloadError::from(error)),
    }

    fs::remove_file(part_path).map_err(DownloadError::from)
}

fn write_all_positioned<F>(
    start_offset: u64,
    data: &[u8],
    mut write: F,
) -> Result<(), DownloadError>
where
    F: FnMut(u64, &[u8]) -> io::Result<usize>,
{
    let mut written = 0_usize;

    while written < data.len() {
        let relative =
            u64::try_from(written).map_err(|_| validation_error("buffer_length_overflow"))?;
        let position = start_offset
            .checked_add(relative)
            .ok_or_else(|| validation_error("range_overflow"))?;
        let remaining = &data[written..];

        match write(position, remaining) {
            Ok(0) => return Err(zero_progress_error()),
            Ok(count) if count > remaining.len() => return Err(invalid_write_count_error()),
            Ok(count) => written += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(DownloadError::from(error)),
        }
    }

    Ok(())
}

#[cfg(unix)]
fn positioned_write(file: &File, offset: u64, data: &[u8]) -> io::Result<usize> {
    file.write_at(data, offset)
}

#[cfg(windows)]
fn positioned_write(file: &File, offset: u64, data: &[u8]) -> io::Result<usize> {
    file.seek_write(data, offset)
}

#[cfg(not(any(unix, windows)))]
fn positioned_write(_file: &File, _offset: u64, _data: &[u8]) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "positioned writes are not supported on this platform",
    ))
}

fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn sync_parent_directories(part_path: &Path, final_path: &Path) -> Result<(), DownloadError> {
    let final_parent = parent_directory(final_path);
    sync_directory(final_parent)?;

    let part_parent = parent_directory(part_path);
    if part_parent != final_parent {
        sync_directory(part_parent)?;
    }

    Ok(())
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> Result<(), DownloadError> {
    let handle = File::open(directory).map_err(|_| directory_sync_failed_error())?;
    handle.sync_all().map_err(|_| directory_sync_failed_error())
}

#[cfg(windows)]
fn sync_directory(directory: &Path) -> Result<(), DownloadError> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    // A directory must be opened with FILE_FLAG_BACKUP_SEMANTICS. Write access
    // is required for FlushFileBuffers to accept the directory handle.
    let handle = OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(directory)
        .map_err(|_| directory_sync_failed_error())?;
    handle.sync_all().map_err(|_| directory_sync_failed_error())
}

#[cfg(not(any(unix, windows)))]
fn sync_directory(_directory: &Path) -> Result<(), DownloadError> {
    Err(storage_error("directory_barrier_unsupported"))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new() -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock must be after the Unix epoch")
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("downpour-sink-{}-{nonce}-{id}", std::process::id()));
            fs::create_dir_all(&path).expect("create test directory");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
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

    fn open_sink(part_path: &Path, total_size: u64) -> PartFileSink {
        PartFileSink::open(part_path, total_size, DurabilityPolicy::Durable)
            .expect("open partial file sink")
    }

    fn assert_part_locked(error: DownloadError) {
        assert_eq!(error.kind(), DownloadErrorKind::Conflict);
        assert_eq!(error.reason_code(), "part_locked");
    }

    #[test]
    fn open_preserves_existing_bytes_and_does_not_preallocate() {
        let dir = TestDir::new();
        let part_path = dir.join("existing.part");
        fs::write(&part_path, b"existing").expect("seed partial file");

        let sink = open_sink(&part_path, 4096);
        assert_eq!(sink.len().expect("read physical length"), 8);
        assert_eq!(
            fs::read(&part_path).expect("read seeded bytes"),
            b"existing"
        );
        assert_eq!(sink.total_size(), 4096);
        assert_eq!(sink.durability(), DurabilityPolicy::Durable);
        assert_eq!(sink.part_path(), part_path);

        let error = PartFileSink::open(&part_path, 4096, DurabilityPolicy::Durable)
            .expect_err("second sink must not acquire the same lock");
        assert_part_locked(error);
        drop(sink);
    }

    #[test]
    fn out_of_order_positional_writes_reassemble_correctly() {
        let dir = TestDir::new();
        let part_path = dir.join("ordered.part");
        let final_path = dir.join("ordered.bin");
        let sink = open_sink(&part_path, 11);

        sink.write_at(6, b"world")
            .expect("write trailing range first");
        sink.write_at(0, b"hello ")
            .expect("write leading range second");
        sink.write_at(11, &[])
            .expect("empty write at the exclusive end is valid");

        assert_eq!(sink.checked_bounds(0, 11).expect("valid bounds"), 0..11);
        assert_eq!(sink.len().expect("query physical length"), 11);
        assert_eq!(
            fs::read(&part_path).expect("read reassembled bytes"),
            b"hello world"
        );

        sink.sync_data().expect("sync data explicitly");
        sink.sync_all().expect("sync data and metadata explicitly");
        sink.commit(&final_path).expect("commit complete file");

        assert_eq!(
            fs::read(&final_path).expect("read committed bytes"),
            b"hello world"
        );
        assert!(!part_path.try_exists().expect("query part path"));
    }

    #[test]
    fn concurrent_positional_writes_use_one_shared_handle() {
        const WRITER_COUNT: usize = 6;
        const CHUNK_SIZE: usize = 257;

        let dir = TestDir::new();
        let part_path = dir.join("concurrent.part");
        let final_path = dir.join("concurrent.bin");
        let total_size = u64::try_from(WRITER_COUNT * CHUNK_SIZE).expect("fits in u64");
        let sink = Arc::new(open_sink(&part_path, total_size));
        let start = Arc::new(Barrier::new(WRITER_COUNT));
        let mut threads = Vec::with_capacity(WRITER_COUNT);

        for writer in (0..WRITER_COUNT).rev() {
            let sink = Arc::clone(&sink);
            let start = Arc::clone(&start);
            let data = vec![u8::try_from(writer + 1).expect("fits in u8"); CHUNK_SIZE];
            let offset = u64::try_from(writer * CHUNK_SIZE).expect("fits in u64");

            threads.push(thread::spawn(move || {
                start.wait();
                sink.write_at(offset, &data)
                    .expect("concurrent positioned write");
            }));
        }

        for thread in threads {
            thread.join().expect("writer thread must not panic");
        }

        let expected = (0..WRITER_COUNT)
            .flat_map(|writer| {
                let value = u8::try_from(writer + 1).expect("fits in u8");
                vec![value; CHUNK_SIZE]
            })
            .collect::<Vec<_>>();
        assert_eq!(
            fs::read(&part_path).expect("read concurrently written file"),
            expected
        );

        let sink = Arc::try_unwrap(sink).expect("all writer handles must be released");
        sink.commit(&final_path).expect("commit concurrent result");
        assert_eq!(
            fs::read(&final_path).expect("read committed concurrent file"),
            expected
        );
    }

    #[test]
    fn bounds_and_overflow_rejection_preserves_existing_bytes() {
        let dir = TestDir::new();
        let part_path = dir.join("bounds.part");
        let sink = open_sink(&part_path, 8);

        sink.write_at(0, b"abc").expect("write initial bytes");
        let before = fs::read(&part_path).expect("capture initial bytes");

        let out_of_bounds = sink
            .write_at(7, b"xy")
            .expect_err("write past total size must fail");
        assert_eq!(out_of_bounds.kind(), DownloadErrorKind::Validation);
        assert_eq!(out_of_bounds.reason_code(), "range_out_of_bounds");

        let overflow = sink
            .write_at(u64::MAX, b"x")
            .expect_err("offset overflow must fail");
        assert_eq!(overflow.kind(), DownloadErrorKind::Validation);
        assert_eq!(overflow.reason_code(), "range_overflow");

        let empty_past_end = sink
            .write_at(9, &[])
            .expect_err("empty range past the end must fail");
        assert_eq!(empty_past_end.reason_code(), "range_out_of_bounds");

        let bounds_overflow = sink
            .checked_bounds(u64::MAX, 1)
            .expect_err("bounds addition must fail");
        assert_eq!(bounds_overflow.reason_code(), "range_overflow");

        let bounds_oob = sink
            .checked_bounds(7, 2)
            .expect_err("bounds past end must fail");
        assert_eq!(bounds_oob.reason_code(), "range_out_of_bounds");

        assert_eq!(
            fs::read(&part_path).expect("read bytes after rejected writes"),
            before
        );
        assert_eq!(sink.len().expect("query unchanged length"), 3);
    }

    #[test]
    fn explicit_set_len_is_bounded_and_never_called_automatically() {
        let dir = TestDir::new();
        let part_path = dir.join("resize.part");
        let sink = open_sink(&part_path, 8);

        assert_eq!(sink.len().expect("new file length"), 0);
        sink.set_len(4).expect("explicitly extend within bounds");
        assert_eq!(sink.len().expect("explicit length"), 4);

        let error = sink
            .set_len(9)
            .expect_err("length above total size must be rejected");
        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "length_out_of_bounds");
        assert_eq!(sink.len().expect("length unchanged after rejection"), 4);
    }

    #[test]
    fn positioned_write_loop_handles_short_writes_and_interrupts() {
        let mut calls = Vec::new();
        let mut script = VecDeque::from([
            Ok(2),
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "interrupted retry",
            )),
            Ok(1),
            Ok(3),
        ]);

        write_all_positioned(0, b"abcdef", |offset, remaining| {
            calls.push((offset, remaining.len()));
            script.pop_front().expect("scripted write result")
        })
        .expect("partial write sequence must complete");

        assert_eq!(calls, vec![(0, 6), (2, 4), (2, 4), (3, 3)]);
    }

    #[test]
    fn positioned_write_loop_rejects_zero_progress_and_invalid_counts() {
        let error =
            write_all_positioned(7, b"abc", |_, _| Ok(0)).expect_err("zero-byte write must fail");
        assert_eq!(error.kind(), DownloadErrorKind::Storage);
        assert_eq!(error.reason_code(), "zero_progress_write");

        let error = write_all_positioned(0, b"abc", |_, _| Ok(4))
            .expect_err("over-reported write count must fail");
        assert_eq!(error.kind(), DownloadErrorKind::Internal);
        assert_eq!(error.reason_code(), "invalid_write_count");

        let error = write_all_positioned(0, b"abc", |_, _| {
            Err(io::Error::other("sensitive upstream detail"))
        })
        .expect_err("I/O error must be sanitized");
        assert_eq!(error.kind(), DownloadErrorKind::Internal);
        assert_eq!(error.reason_code(), "io_error");
        assert!(!error.to_string().contains("sensitive"));

        let mut called = false;
        write_all_positioned(0, &[], |_, _| {
            called = true;
            Ok(0)
        })
        .expect("empty input needs no write");
        assert!(!called);
    }

    #[test]
    fn relaxed_commit_publishes_without_durability_barriers() {
        let dir = TestDir::new();
        let part_path = dir.join("relaxed.part");
        let final_path = dir.join("relaxed.bin");
        let sink = PartFileSink::open(&part_path, 4, DurabilityPolicy::Relaxed)
            .expect("open relaxed sink");
        assert_eq!(sink.durability(), DurabilityPolicy::Relaxed);
        sink.write_at(0, b"fast").expect("write relaxed payload");
        sink.commit(&final_path).expect("relaxed commit");

        assert_eq!(fs::read(&final_path).expect("read relaxed file"), b"fast");
        assert!(
            !part_path
                .try_exists()
                .expect("part removed on relaxed commit")
        );
    }

    #[test]
    fn zero_length_file_commits_successfully() {
        let dir = TestDir::new();
        let part_path = dir.join("empty.part");
        let final_path = dir.join("empty.bin");
        let sink = open_sink(&part_path, 0);

        assert_eq!(sink.len().expect("empty file length"), 0);
        sink.write_at(0, &[]).expect("empty write at zero is valid");
        let error = sink
            .write_at(1, &[])
            .expect_err("non-zero offset for empty resource must fail");
        assert_eq!(error.reason_code(), "range_out_of_bounds");
        sink.commit(&final_path).expect("commit empty file");

        assert_eq!(fs::metadata(&final_path).expect("final metadata").len(), 0);
        assert!(!part_path.try_exists().expect("part path removed"));
    }

    #[test]
    fn commit_rejects_incomplete_file_and_preserves_part() {
        let dir = TestDir::new();
        let part_path = dir.join("incomplete.part");
        let final_path = dir.join("incomplete.bin");
        let sink = open_sink(&part_path, 8);
        sink.write_at(0, b"abc").expect("write partial data");

        let error = sink
            .commit(&final_path)
            .expect_err("length mismatch must fail commit");
        assert_eq!(error.kind(), DownloadErrorKind::Storage);
        assert_eq!(error.reason_code(), "part_length_mismatch");
        assert_eq!(fs::read(&part_path).expect("part is preserved"), b"abc");
        assert!(!final_path.try_exists().expect("final path must be absent"));

        let guard = lock_part_file(&part_path).expect("lock is released on commit error");
        drop(guard);
    }

    #[test]
    fn drop_without_commit_preserves_part_and_releases_lock() {
        let dir = TestDir::new();
        let part_path = dir.join("dropped.part");

        {
            let sink = open_sink(&part_path, 7);
            sink.write_at(0, b"partial").expect("write partial data");
        }

        assert_eq!(
            fs::read(&part_path).expect("part survives drop"),
            b"partial"
        );
        let guard = lock_part_file(&part_path).expect("drop must release the lock");
        assert_eq!(
            guard
                .open_part_file()
                .expect("open preserved part")
                .metadata()
                .expect("query preserved part")
                .len(),
            7
        );
        drop(guard);
    }

    #[test]
    fn existing_destination_is_refused_and_replace_is_explicit() {
        let dir = TestDir::new();
        let part_path = dir.join("replace.part");
        let final_path = dir.join("replace.bin");
        fs::write(&final_path, b"keep").expect("seed destination");

        let sink = open_sink(&part_path, 3);
        sink.write_at(0, b"new").expect("write replacement");
        let error = sink
            .commit(&final_path)
            .expect_err("default policy must refuse existing destination");
        assert_eq!(error.kind(), DownloadErrorKind::Conflict);
        assert_eq!(error.reason_code(), "destination_exists");
        assert_eq!(
            fs::read(&final_path).expect("destination unchanged"),
            b"keep"
        );
        assert_eq!(
            fs::read(&part_path).expect("part preserved after refusal"),
            b"new"
        );

        let guard = lock_part_file(&part_path).expect("lock released after refusal");
        drop(guard);

        let sink = open_sink(&part_path, 3);
        sink.commit_with_policy(&final_path, CommitPolicy::ReplaceExisting)
            .expect("explicit replacement must succeed");
        assert_eq!(fs::read(&final_path).expect("replaced bytes"), b"new");
        assert!(!part_path.try_exists().expect("part removed after replace"));
    }

    #[test]
    fn lock_remains_held_through_publish_and_barrier() {
        let dir = TestDir::new();
        let part_path = dir.join("locked.part");
        let final_path = dir.join("locked.bin");
        let sink = open_sink(&part_path, 4);
        sink.write_at(0, b"data").expect("write complete data");

        let hook_part_path = part_path.clone();
        sink.commit_inner(&final_path, CommitPolicy::RefuseOverwrite, || {
            assert!(final_path.try_exists().expect("query published path"));
            assert!(!hook_part_path.try_exists().expect("query part path"));

            let error = lock_part_file(&hook_part_path)
                .expect_err("sidecar lock must still be held after publication");
            assert_part_locked(error);
            Ok(())
        })
        .expect("commit with in-progress lock observation must succeed");

        assert_eq!(fs::read(&final_path).expect("read committed file"), b"data");
        let guard = lock_part_file(&part_path).expect("lock released after barrier");
        drop(guard);
    }

    #[test]
    fn durable_commit_synchronizes_parent_directory_on_supported_platform() {
        let dir = TestDir::new();
        sync_directory(dir.path()).expect("test directory barrier must be supported");
    }

    #[test]
    fn commit_rejects_same_part_and_destination_path() {
        let dir = TestDir::new();
        let part_path = dir.join("same.part");
        let sink = open_sink(&part_path, 0);

        let error = sink
            .commit(&part_path)
            .expect_err("part and destination must be distinct");
        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "destination_same_as_part");
        assert!(part_path.try_exists().expect("part path preserved"));
    }
}
