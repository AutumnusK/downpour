//! Filesystem free-space checks for download planning.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::config::DiskReservePolicy;
use crate::error::{DownloadError, DownloadErrorKind};

fn disk_space_overflow() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Storage, "disk_space_overflow")
}

fn insufficient_disk_space() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Storage, "insufficient_disk_space")
}

/// A source of filesystem free-space measurements.
///
/// Implementations report the bytes available on the volume that would hold a
/// download target. [`FsSpaceProbe`] is the production implementation; callers
/// can provide a deterministic implementation in tests.
pub trait SpaceProbe {
    /// Returns the bytes available for a download at `path`.
    ///
    /// `path` may refer to an existing file or directory, or to a target that
    /// has not been created yet.
    ///
    /// # Errors
    ///
    /// Returns a [`DownloadError`] when free space cannot be determined.
    fn available_space(&self, path: &Path) -> Result<u64, DownloadError>;
}

/// Production [`SpaceProbe`] backed by `fs4::available_space`.
///
/// When the requested path does not exist, this probe walks to the nearest
/// existing ancestor and queries that ancestor's volume. A preflight result is
/// advisory: other processes can consume space before or during the download,
/// so callers must still handle `ENOSPC` and storage-full write errors.
#[derive(Clone, Copy, Debug, Default)]
pub struct FsSpaceProbe;

impl SpaceProbe for FsSpaceProbe {
    fn available_space(&self, path: &Path) -> Result<u64, DownloadError> {
        let existing = nearest_existing_ancestor(path).map_err(DownloadError::from)?;
        fs4::available_space(existing).map_err(DownloadError::from)
    }
}

fn nearest_existing_ancestor(path: &Path) -> io::Result<PathBuf> {
    let mut current = if path.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        path.to_path_buf()
    };

    loop {
        match fs::metadata(&current) {
            Ok(_) => return Ok(current),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if let Some(parent) = current
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                {
                    let next = parent.to_path_buf();
                    if next != current {
                        current = next;
                        continue;
                    }
                }

                if !current.is_absolute() && current.as_os_str() != "." {
                    current = PathBuf::from(".");
                    continue;
                }

                return Err(error);
            }
            Err(error) => return Err(error),
        }
    }
}

/// Calculates the free space required before writing `remaining_bytes`.
///
/// The reserve is the larger of [`DiskReservePolicy::min_free_bytes`] and the
/// policy's percentage of `remaining_bytes`, rounded up to a whole byte. The
/// returned total is `remaining_bytes` plus that reserve.
///
/// # Errors
///
/// Returns [`DownloadErrorKind::Validation`] if `policy` is invalid, or
/// [`DownloadErrorKind::Storage`] with reason code `disk_space_overflow` if
/// the reserve or total cannot be represented by a `u64`.
pub fn required_free_bytes(
    remaining_bytes: u64,
    policy: &DiskReservePolicy,
) -> Result<u64, DownloadError> {
    policy.validate()?;

    let scaled = remaining_bytes
        .checked_mul(u64::from(policy.reserve_percent))
        .ok_or_else(disk_space_overflow)?;
    let percentage_reserve = scaled.div_ceil(100);
    let reserve = policy.min_free_bytes.max(percentage_reserve);

    remaining_bytes
        .checked_add(reserve)
        .ok_or_else(disk_space_overflow)
}

/// Verifies that a volume has enough free space for a download.
///
/// The check compares [`SpaceProbe::available_space`] for `path` with the
/// checked value returned by [`required_free_bytes`]. When space is
/// insufficient, this returns [`DownloadErrorKind::Storage`] with reason code
/// `insufficient_disk_space`.
///
/// A successful preflight does not replace handling `ENOSPC` or storage-full
/// errors from writes: free space can change after the check completes.
///
/// # Errors
///
/// Returns a probe error unchanged, or a validation, overflow, or insufficient
/// space error as described above.
pub fn ensure_free_space<P>(
    probe: &P,
    path: &Path,
    remaining_bytes: u64,
    policy: &DiskReservePolicy,
) -> Result<(), DownloadError>
where
    P: SpaceProbe + ?Sized,
{
    let required = required_free_bytes(remaining_bytes, policy)?;
    let available = probe.available_space(path)?;

    if available < required {
        return Err(insufficient_disk_space());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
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
            let path = std::env::temp_dir().join(format!(
                "downpour-space-{}-{nonce}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create test directory");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct FakeSpaceProbe {
        result: Result<u64, DownloadError>,
    }

    impl SpaceProbe for FakeSpaceProbe {
        fn available_space(&self, _path: &Path) -> Result<u64, DownloadError> {
            self.result
        }
    }

    fn policy(min_free_bytes: u64, reserve_percent: u8) -> DiskReservePolicy {
        DiskReservePolicy {
            min_free_bytes,
            reserve_percent,
        }
    }

    fn assert_insufficient(error: DownloadError) {
        assert_eq!(error.kind(), DownloadErrorKind::Storage);
        assert_eq!(error.reason_code(), "insufficient_disk_space");
    }

    #[test]
    fn execute_at_exact_boundary_succeeds_and_one_byte_short_fails() {
        let reserve = policy(100, 10);
        let required = required_free_bytes(1_000, &reserve).expect("calculate requirement");
        assert_eq!(required, 1_100);

        let exact = FakeSpaceProbe {
            result: Ok(required),
        };
        assert_eq!(
            ensure_free_space(&exact, Path::new("artifact.part"), 1_000, &reserve),
            Ok(())
        );

        let short = FakeSpaceProbe {
            result: Ok(required - 1),
        };
        let error = ensure_free_space(&short, Path::new("artifact.part"), 1_000, &reserve)
            .expect_err("one byte below requirement must fail");
        assert_insufficient(error);
    }

    #[test]
    fn reserve_uses_the_larger_of_minimum_bytes_and_percentage() {
        let minimum_dominates = policy(500, 5);
        assert_eq!(
            required_free_bytes(1_000, &minimum_dominates).expect("calculate requirement"),
            1_500
        );

        let percentage_dominates = policy(100, 20);
        assert_eq!(
            required_free_bytes(1_000, &percentage_dominates).expect("calculate requirement"),
            1_200
        );
    }

    #[test]
    fn percentage_reserve_rounds_up_and_zero_percent_is_supported() {
        assert_eq!(
            required_free_bytes(101, &policy(0, 5)).expect("calculate rounded requirement"),
            107
        );
        assert_eq!(
            required_free_bytes(0, &policy(256, 50)).expect("calculate zero-byte requirement"),
            256
        );
    }

    #[test]
    fn checked_arithmetic_rejects_percentage_and_total_overflow() {
        let percentage_overflow = required_free_bytes(u64::MAX, &policy(0, 2))
            .expect_err("percentage calculation must overflow");
        assert_eq!(percentage_overflow.kind(), DownloadErrorKind::Storage);
        assert_eq!(percentage_overflow.reason_code(), "disk_space_overflow");

        let total_overflow =
            required_free_bytes(u64::MAX - 5, &policy(10, 0)).expect_err("addition must overflow");
        assert_eq!(total_overflow.kind(), DownloadErrorKind::Storage);
        assert_eq!(total_overflow.reason_code(), "disk_space_overflow");
    }

    #[test]
    fn invalid_reserve_policy_is_rejected_before_probing() {
        let error = required_free_bytes(1_000, &policy(0, 51))
            .expect_err("percentage above the configured maximum must fail");
        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "disk_reserve_percent_out_of_range");
    }

    #[test]
    fn probe_errors_are_propagated_without_remapping() {
        let expected = DownloadError::new(DownloadErrorKind::Network, "probe_unavailable");
        let probe = FakeSpaceProbe {
            result: Err(expected),
        };

        let error = ensure_free_space(&probe, Path::new("artifact.part"), 1, &policy(0, 0))
            .expect_err("probe error must propagate");
        assert_eq!(error, expected);
    }

    #[test]
    fn missing_parent_chain_falls_back_to_nearest_existing_ancestor() {
        let dir = TestDir::new();
        let target = dir.path().join("missing").join("nested").join("file.part");

        let ancestor = nearest_existing_ancestor(&target).expect("resolve existing ancestor");
        assert_eq!(ancestor, dir.path());

        assert!(
            FsSpaceProbe.available_space(&target).is_ok(),
            "probe ancestor volume through FsSpaceProbe"
        );
    }

    #[test]
    fn empty_relative_target_falls_back_to_current_directory() {
        let ancestor = nearest_existing_ancestor(Path::new("")).expect("resolve current directory");
        assert_eq!(ancestor, PathBuf::from("."));
    }
}
