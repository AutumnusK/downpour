//! High-level downloader facade.

use crate::cancel::ControlToken;
use crate::config::DownloadConfig;
use crate::error::DownloadError;
use crate::fetch::RetryingHttpClient;
use crate::file::{FileDownloadEngine, FileDownloadReport, FileDownloadRequest};
use crate::ip_policy::IpAddressPolicy;
use crate::object::{
    BatchReport, HttpObjectSpec, ObjectBatchOptions, ObjectConsumer, run_http_object_batch,
};
use crate::policy::UrlPolicy;
use crate::progress::ProgressTracker;
use crate::transport::HttpTransport;

/// High-level, cloneable downloader facade.
///
/// A downloader owns one validated HTTP transport/retry client and can run
/// single-file downloads and bounded HTTP object batches. It never starts
/// external processes, installs downloaded content, or logs URLs, headers,
/// tokens, or file paths.
///
/// Use [`Downloader::new`] with a [`UrlPolicy`] and [`DownloadConfig`]. For
/// local tests, a policy created with `allow_loopback_for_tests` opt-in uses the
/// test-only loopback IP policy; production URL policies never permit loopback.
#[derive(Clone)]
pub struct Downloader {
    config: DownloadConfig,
    client: RetryingHttpClient,
    files: FileDownloadEngine,
}

impl Downloader {
    /// Creates a downloader from a validated URL policy and configuration.
    ///
    /// The transport is configured with the policy's timeout limits, rustls,
    /// disabled redirects/proxies/decompression, HTTP/1.1, and the matching
    /// production or test-only IP policy.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, transport, or retry configuration error.
    pub fn new(url_policy: UrlPolicy, config: DownloadConfig) -> Result<Self, DownloadError> {
        config.validate()?;

        let ip_policy = if url_policy.allows_loopback_for_tests() {
            IpAddressPolicy::loopback_for_tests()
        } else {
            IpAddressPolicy::production()
        };
        let transport = HttpTransport::new(url_policy, ip_policy, config.timeouts)?;
        let client = RetryingHttpClient::new(transport, config.retry)?;
        let files = FileDownloadEngine::new(client.clone(), config.clone())?;

        Ok(Self {
            config,
            client,
            files,
        })
    }

    /// Returns the validated configuration used by this downloader.
    #[must_use]
    pub const fn config(&self) -> &DownloadConfig {
        &self.config
    }

    /// Downloads, verifies, and publishes one file.
    ///
    /// The operation uses the engine's range/resume pipeline, bounded
    /// concurrency, disk-space preflight, journal checkpoints, and durable
    /// commit. If [`FileDownloadRequest::max_total_bytes`] is set, an oversized
    /// resource is rejected after probing and before a partial file is opened.
    /// Cancellation and transfer failures preserve valid partial state for a
    /// later attempt.
    ///
    /// # Errors
    ///
    /// Returns sanitized input, network, timeout, integrity, storage, conflict,
    /// unsupported, or cancellation errors.
    pub async fn download_file(
        &self,
        request: &FileDownloadRequest,
        control: &ControlToken,
        progress: &ProgressTracker,
    ) -> Result<FileDownloadReport, DownloadError> {
        self.files.download(request, control, progress).await
    }

    /// Downloads a bounded batch of HTTP objects with fail-fast, cancellation-
    /// aware scheduling.
    ///
    /// Requests are executed by the same validated retry client, and the
    /// consumer receives accepted response bytes. See [`HttpObjectSpec`] for
    /// per-object body limits and [`ObjectConsumer`] for consumer semantics.
    ///
    /// The repository includes a complete
    /// [HTTP object batch example](https://github.com/AutumnusK/downpour/blob/main/examples/http_object_batch.rs).
    ///
    /// # Errors
    ///
    /// Returns sanitized request, HTTP, limit, consumer, or cancellation
    /// errors.
    pub async fn download_objects<C>(
        &self,
        specs: Vec<HttpObjectSpec>,
        consumer: C,
        options: ObjectBatchOptions,
        control: &ControlToken,
        progress: &ProgressTracker,
    ) -> Result<BatchReport, DownloadError>
    where
        C: ObjectConsumer + 'static,
    {
        run_http_object_batch(
            self.client.clone(),
            specs,
            consumer,
            options,
            control.clone(),
            progress.clone(),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;
    use url::Url;

    use super::*;
    use crate::config::ConnectionLimits;
    use crate::progress::ProgressStage;
    use crate::verify::hash_bytes;

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    const WAIT: Duration = Duration::from_secs(5);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock should be after epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "downpour-downloader-{}-{nonce}-{id}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &std::path::Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    async fn read_request(stream: &mut tokio::net::TcpStream) {
        let mut data = Vec::new();
        let mut buffer = [0_u8; 1024];
        loop {
            let count = timeout(WAIT, stream.read(&mut buffer))
                .await
                .expect("request read timed out")
                .expect("request read failed");
            assert!(count > 0);
            data.extend_from_slice(&buffer[..count]);
            if data.windows(4).any(|window| window == b"\r\n\r\n") {
                return;
            }
        }
    }

    #[tokio::test]
    async fn downloader_downloads_a_small_file_end_to_end() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept request");
                read_request(&mut stream).await;
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                    )
                    .await
                    .expect("write response");
                stream.flush().await.expect("flush response");
            }
        });

        let dir = TempDir::new();
        let part = dir.path().join("file.part");
        let destination = dir.path().join("file.bin");
        let url = Url::parse(&format!("http://{addr}/file.bin")).expect("valid test URL");
        let url_policy = UrlPolicy::builder()
            .allow_loopback_for_tests(&format!("http://{addr}"))
            .expect("allow loopback test origin")
            .build()
            .expect("build URL policy");
        let config = DownloadConfig::default();
        let downloader = Downloader::new(url_policy, config).expect("build downloader");
        let request = FileDownloadRequest::new([url], part.clone(), destination.clone());
        let control = ControlToken::new();
        let progress = ProgressTracker::new();

        let report = timeout(
            WAIT,
            downloader.download_file(&request, &control, &progress),
        )
        .await
        .expect("download timed out")
        .expect("download succeeded");

        assert_eq!(report.total_bytes, 5);
        assert_eq!(report.mode, crate::file::FileDownloadMode::SingleStream);
        assert_eq!(report.digest, hash_bytes(b"hello"));
        assert_eq!(
            std::fs::read(&destination).expect("read destination"),
            b"hello"
        );
        assert_eq!(progress.snapshot().stage, ProgressStage::Completed);
        assert_eq!(progress.snapshot().active_connections, 0);
        server.await.expect("server task should finish");
    }

    #[test]
    fn downloader_rejects_relaxed_durability_with_fast_resume() {
        let url_policy =
            UrlPolicy::new([crate::policy::Origin::parse("https://example.com").expect("origin")])
                .expect("policy");
        let config = DownloadConfig {
            durability: crate::config::DurabilityPolicy::Relaxed,
            ..Default::default()
        };

        let error = match Downloader::new(url_policy, config) {
            Ok(_) => panic!("relaxed durability with fast resume must fail"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), crate::error::DownloadErrorKind::Validation);
        assert_eq!(
            error.reason_code(),
            "relaxed_durability_requires_full_resume"
        );
    }

    #[test]
    fn downloader_rejects_invalid_configuration() {
        let url_policy =
            UrlPolicy::new([crate::policy::Origin::parse("https://example.com").expect("origin")])
                .expect("policy");
        let mut config = DownloadConfig::default();
        config.connection_limits = ConnectionLimits {
            max_total: 0,
            ..config.connection_limits
        };
        let error = match Downloader::new(url_policy, config) {
            Ok(_) => panic!("invalid config must fail"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), crate::error::DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "connections_max_total_out_of_range");
    }
}
