//! Exclusive locking for partial download files.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use fs4::{FileExt, TryLockError};

use crate::error::{DownloadError, DownloadErrorKind};

fn part_locked_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Conflict, "part_locked")
}

fn sidecar_lock_path(part_path: &Path) -> PathBuf {
    let mut lock_name = part_path.as_os_str().to_os_string();
    lock_name.push(".lock");
    PathBuf::from(lock_name)
}

/// An exclusive OS-level lock on a partial download.
///
/// The guard holds a lock on a sibling sidecar file, formed by appending
/// `.lock` to the `.part` path. The `.part` data file is not opened or modified
/// when the lock is acquired. Call [`PartFileLock::open_part_file`] to obtain a
/// data handle while the guard is alive.
///
/// Because the lock belongs to the sidecar rather than the data file, the data
/// file can be closed and renamed while the guard remains alive. The lock stays
/// held until this guard is dropped. Stale `.lock` files are harmless: the OS
/// releases the lock when the owning handle closes, even if the file remains.
/// Do not delete or rename a `.lock` file while another holder might acquire
/// it, because unlinking can race with another process and split ownership
/// across different filesystem objects.
pub struct PartFileLock {
    part_path: PathBuf,
    #[cfg(test)]
    lock_path: PathBuf,
    _lock_file: File,
}

impl fmt::Debug for PartFileLock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PartFileLock")
            .field("locked", &true)
            .finish()
    }
}

impl PartFileLock {
    /// Returns the `.part` data path protected by this guard.
    #[must_use]
    pub fn part_path(&self) -> &Path {
        &self.part_path
    }

    /// Returns the sibling sidecar path holding the OS-level lock.
    #[cfg(test)]
    #[must_use]
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Opens the `.part` data file for the lock owner.
    ///
    /// The file is created when absent and opened for reading and writing
    /// without truncation. The returned handle is independent of the sidecar
    /// lock: callers may close it before renaming the data file while this
    /// guard remains alive.
    ///
    /// # Errors
    ///
    /// Returns a sanitized [`DownloadError`] when the data file cannot be
    /// opened.
    pub fn open_part_file(&self) -> Result<File, DownloadError> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.part_path)
            .map_err(DownloadError::from)
    }
}

/// Acquires an exclusive OS-level lock for a partial download.
///
/// Locking is performed on a sibling sidecar path formed by appending `.lock`
/// to `part_path`. The `.part` file itself is not opened, created, truncated,
/// or otherwise modified by this function. Call [`PartFileLock::open_part_file`]
/// after acquiring the guard to access the data file.
///
/// Lock contention is reported as [`DownloadErrorKind::Conflict`] with the
/// reason code `part_locked`. Other sidecar open or lock failures use the
/// standard I/O error mapping from [`DownloadError::from`].
///
/// The sidecar file may remain on disk after the guard is dropped. That stale
/// file is harmless and is reused by later acquisitions. Do not delete or
/// rename the sidecar file during a race; unlinking can allow two holders to
/// lock different filesystem objects at the same path.
///
/// # Errors
///
/// Returns a [`DownloadError`] when the sidecar cannot be opened or its
/// exclusive lock cannot be acquired.
pub fn lock_part_file(part_path: &Path) -> Result<PartFileLock, DownloadError> {
    let lock_path = sidecar_lock_path(part_path);
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(DownloadError::from)?;

    match FileExt::try_lock(&lock_file) {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Err(part_locked_error()),
        Err(TryLockError::Error(error)) => return Err(DownloadError::from(error)),
    }

    Ok(PartFileLock {
        part_path: part_path.to_path_buf(),
        #[cfg(test)]
        lock_path,
        _lock_file: lock_file,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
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
                .join(format!("downpour-lock-{}-{nonce}-{id}", std::process::id()));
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

    fn assert_part_locked(error: DownloadError) {
        assert_eq!(error.kind(), DownloadErrorKind::Conflict);
        assert_eq!(error.reason_code(), "part_locked");
    }

    fn path_exists(path: &Path) -> bool {
        path.try_exists().expect("query test path")
    }

    fn read_part(guard: &PartFileLock) -> Vec<u8> {
        let mut file = guard.open_part_file().expect("open part file");
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).expect("read part file");
        contents
    }

    #[test]
    fn lock_acquisition_uses_sidecar_and_opens_data_separately() {
        let dir = TestDir::new();
        let part_path = dir.join("new-download.part");
        let expected_lock_path = dir.join("new-download.part.lock");

        assert!(!path_exists(&part_path));
        assert!(!path_exists(&expected_lock_path));

        let guard = lock_part_file(&part_path).expect("acquire sidecar lock");
        assert_eq!(guard.part_path(), part_path);
        assert_eq!(guard.lock_path(), expected_lock_path);
        assert!(
            guard
                .lock_path()
                .metadata()
                .expect("query lock file")
                .is_file()
        );
        assert!(
            !path_exists(&part_path),
            "locking must not create the data file before open_part_file"
        );

        let mut data_file = guard.open_part_file().expect("open part file for writing");
        data_file
            .write_all(b"partial bytes")
            .expect("write part file");
        data_file.flush().expect("flush part file");
        drop(data_file);

        assert_eq!(read_part(&guard), b"partial bytes");
        assert_eq!(
            fs::read(&part_path).expect("read data file while sidecar is locked"),
            b"partial bytes"
        );
    }

    #[test]
    fn second_lock_attempt_is_rejected_without_creating_data_file() {
        let dir = TestDir::new();
        let part_path = dir.join("shared.part");
        let _first = lock_part_file(&part_path).expect("acquire first lock");

        let error = lock_part_file(&part_path).expect_err("second lock must fail");
        assert_part_locked(error);
        assert!(
            !path_exists(&part_path),
            "contention must not create the data file"
        );
    }

    #[test]
    fn rejected_lock_does_not_truncate_or_modify_existing_contents() {
        let dir = TestDir::new();
        let part_path = dir.join("existing.part");
        let original = b"existing content must survive";
        fs::write(&part_path, original).expect("seed partial file");

        let first = lock_part_file(&part_path).expect("acquire first lock");
        assert_eq!(read_part(&first), original);

        let error = lock_part_file(&part_path).expect_err("second lock must fail");
        assert_part_locked(error);
        assert_eq!(
            fs::read(&part_path).expect("read existing data during contention"),
            original
        );
        assert_eq!(read_part(&first), original);

        drop(first);
        assert_eq!(
            fs::read(&part_path).expect("read existing data after lock release"),
            original
        );
    }

    #[test]
    fn lock_remains_held_while_part_file_is_renamed() {
        let dir = TestDir::new();
        let part_path = dir.join("download.part");
        let final_path = dir.join("download.bin");
        fs::write(&part_path, b"verified content").expect("seed completed part file");

        let guard = lock_part_file(&part_path).expect("acquire sidecar lock");
        let data_file = guard
            .open_part_file()
            .expect("open data file before rename");
        drop(data_file);

        fs::rename(&part_path, &final_path).expect("rename part file while lock is held");
        assert!(!path_exists(&part_path));
        assert_eq!(
            fs::read(&final_path).expect("read renamed data file"),
            b"verified content"
        );
        assert!(path_exists(guard.lock_path()));

        let error = lock_part_file(&part_path).expect_err("lock must cover the rename");
        assert_part_locked(error);
        assert!(
            !path_exists(&part_path),
            "contention after rename must not recreate the part file"
        );
    }

    #[test]
    fn stale_sidecar_is_reused_after_guard_drop() {
        let dir = TestDir::new();
        let part_path = dir.join("released.part");
        let lock_path = dir.join("released.part.lock");

        let first = lock_part_file(&part_path).expect("acquire initial lock");
        drop(first);
        assert!(
            path_exists(&lock_path),
            "sidecar remains as a harmless stale file"
        );

        let second = lock_part_file(&part_path).expect("reacquire lock after guard drop");
        let data_file = second
            .open_part_file()
            .expect("open part file after reacquire");
        assert!(
            data_file
                .metadata()
                .expect("query opened data file")
                .is_file()
        );
    }
}
