//! HTTP-backed object batch adapter.
//!
//! [`HttpObjectSpec`] describes one bounded GET request, [`HttpObjectFetcher`]
//! adapts a [`RetryingHttpClient`] to the object scheduler, and
//! [`run_http_object_batch`] runs a validated request batch with bounded
//! concurrency.
//!
//! This module does not implement retry, redirect, DNS, URL-policy, or
//! body-buffering logic. All request execution is delegated to the retrying
//! HTTP client and its transport.

use std::fmt;
use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use reqwest::header::HeaderMap;
use url::Url;

use super::scheduler::{
    BatchReport, ObjectBatchOptions, ObjectConsumer, ObjectFetcher, run_object_batch,
};
use crate::cancel::ControlToken;
use crate::error::{DownloadError, DownloadErrorKind};
use crate::fetch::RetryingHttpClient;
use crate::progress::ProgressTracker;

const MAX_BODY_BYTES_ZERO: &str = "http_object_max_body_bytes_zero";
const INDEX_OUT_OF_BOUNDS: &str = "http_object_index_out_of_bounds";

/// A validated HTTP request for one object in a batch.
///
/// The request owns its URL, caller-supplied headers, and explicit maximum
/// response body size. URL origin, DNS, redirect, timeout, and content-encoding
/// policies remain the responsibility of the configured retrying HTTP client.
///
/// The [`fmt::Debug`] implementation redacts the URL and header values so
/// tokens, query strings, and credentials are not exposed through logging.
#[derive(Clone)]
pub struct HttpObjectSpec {
    url: Url,
    headers: HeaderMap,
    max_body_bytes: u64,
}

impl HttpObjectSpec {
    /// Creates a validated request for one object.
    ///
    /// The headers are forwarded to each request attempt. The HTTP transport
    /// may normalize framing headers and replace `Accept-Encoding` with
    /// `identity` according to its documented policy.
    ///
    /// # Errors
    ///
    /// Returns a [`DownloadErrorKind::Validation`] error with reason code
    /// `http_object_max_body_bytes_zero` when `max_body_bytes` is zero.
    pub fn new(url: Url, headers: HeaderMap, max_body_bytes: u64) -> Result<Self, DownloadError> {
        let spec = Self {
            url,
            headers,
            max_body_bytes,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Validates this request's parameters.
    ///
    /// # Errors
    ///
    /// Returns a [`DownloadErrorKind::Validation`] error with reason code
    /// `http_object_max_body_bytes_zero` when the body limit is zero.
    pub fn validate(&self) -> Result<(), DownloadError> {
        if self.max_body_bytes == 0 {
            return Err(DownloadError::new(
                DownloadErrorKind::Validation,
                MAX_BODY_BYTES_ZERO,
            ));
        }
        Ok(())
    }

    /// Returns the request URL.
    #[must_use]
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Returns the caller-supplied request headers.
    #[must_use]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns the maximum response body size in bytes.
    #[must_use]
    pub const fn max_body_bytes(&self) -> u64 {
        self.max_body_bytes
    }
}

impl fmt::Debug for HttpObjectSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpObjectSpec")
            .field("url", &"<redacted>")
            .field("header_count", &self.headers.len())
            .field("max_body_bytes", &self.max_body_bytes)
            .finish()
    }
}

/// An [`ObjectFetcher`] backed by a [`RetryingHttpClient`].
///
/// Each indexed fetch clones the stored request and the configured
/// [`ControlToken`], then calls [`RetryingHttpClient::get_body`] with the exact
/// per-object body limit. The scheduler owns concurrency, fail-fast handling,
/// and progress updates.
#[derive(Clone)]
pub struct HttpObjectFetcher {
    client: RetryingHttpClient,
    specs: Arc<[HttpObjectSpec]>,
    control: ControlToken,
}

impl HttpObjectFetcher {
    /// Creates an HTTP object fetcher for `specs`.
    ///
    /// # Errors
    ///
    /// Validates every request and returns its sanitized validation error when
    /// a request has an invalid body limit.
    pub fn new(
        client: RetryingHttpClient,
        specs: Vec<HttpObjectSpec>,
        control: ControlToken,
    ) -> Result<Self, DownloadError> {
        for spec in &specs {
            spec.validate()?;
        }

        Ok(Self {
            client,
            specs: Arc::from(specs),
            control,
        })
    }

    /// Returns the number of configured objects.
    #[must_use]
    pub fn object_count(&self) -> usize {
        self.specs.len()
    }

    /// Returns `true` when no objects are configured.
    #[cfg(test)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }
}

impl fmt::Debug for HttpObjectFetcher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpObjectFetcher")
            .field("object_count", &self.specs.len())
            .finish_non_exhaustive()
    }
}

impl ObjectFetcher for HttpObjectFetcher {
    fn fetch(
        &self,
        index: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, DownloadError>> + Send + '_>> {
        let Some(spec) = self.specs.get(index) else {
            return Box::pin(ready(Err(DownloadError::new(
                DownloadErrorKind::Input,
                INDEX_OUT_OF_BOUNDS,
            ))));
        };

        let HttpObjectSpec {
            url,
            headers,
            max_body_bytes,
        } = spec.clone();
        let client = self.client.clone();
        let control = self.control.clone();

        Box::pin(async move {
            client
                .get_body(&url, headers, max_body_bytes, &control)
                .await
        })
    }
}

/// Runs an HTTP object batch with bounded concurrency.
///
/// This convenience function constructs an [`HttpObjectFetcher`] and delegates
/// scheduling to [`run_object_batch`]. Requests are therefore fail-fast,
/// cancellation-aware, and bounded by [`ObjectBatchOptions::max_in_flight`].
/// The consumer is invoked after each successful fetch, in completion order
/// rather than input-index order.
///
/// Progress uses the scheduler's semantics: the stage becomes
/// [`ProgressStage::Downloading`](crate::progress::ProgressStage::Downloading)
/// and then
/// [`ProgressStage::Completed`](crate::progress::ProgressStage::Completed) or
/// [`ProgressStage::Failed`](crate::progress::ProgressStage::Failed), while
/// `active_connections` is restored to its prior value after every spawned
/// fetch is joined. Completed byte counts advance only after the consumer
/// accepts an object.
///
/// # Errors
///
/// Returns request-validation errors from [`HttpObjectSpec`], scheduling
/// validation errors from [`ObjectBatchOptions::validate`], sanitized HTTP or
/// transport errors from [`RetryingHttpClient::get_body`], consumer errors, or
/// a cancellation error when the token is cancelled.
pub async fn run_http_object_batch<C>(
    client: RetryingHttpClient,
    specs: Vec<HttpObjectSpec>,
    consumer: C,
    options: ObjectBatchOptions,
    control: ControlToken,
    progress: ProgressTracker,
) -> Result<BatchReport, DownloadError>
where
    C: ObjectConsumer + 'static,
{
    let fetcher = HttpObjectFetcher::new(client, specs, control.clone())?;
    let object_count = fetcher.object_count();
    run_object_batch(fetcher, consumer, object_count, options, control, progress).await
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use reqwest::header::{AUTHORIZATION, HeaderValue};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{Notify, watch};
    use tokio::task::{JoinHandle, JoinSet};
    use tokio::time::timeout;

    use super::*;
    use crate::cancel::OPERATION_CANCELLED;
    use crate::config::{RetryPolicy, TimeoutPolicy};
    use crate::ip_policy::IpAddressPolicy;
    use crate::policy::UrlPolicy;
    use crate::progress::ProgressStage;
    use crate::transport::HttpTransport;

    const TEST_WAIT: Duration = Duration::from_secs(3);

    type HandlerFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
    type Handler = Arc<dyn Fn(TcpStream) -> HandlerFuture + Send + Sync>;

    struct TestServer {
        addr: SocketAddr,
        shutdown: watch::Sender<bool>,
        task: Option<JoinHandle<()>>,
    }

    impl TestServer {
        async fn spawn<F, Fut>(handler: F) -> Self
        where
            F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
            Fut: Future<Output = ()> + Send + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handler: Handler = Arc::new(move |stream| Box::pin(handler(stream)));
            let (shutdown, mut shutdown_rx) = watch::channel(false);

            let task = tokio::spawn(async move {
                let mut handlers = JoinSet::new();

                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => break,
                        accepted = listener.accept() => {
                            let Ok((stream, _)) = accepted else {
                                break;
                            };
                            let handler = Arc::clone(&handler);
                            handlers.spawn(async move {
                                handler(stream).await;
                            });
                        }
                        Some(_) = handlers.join_next(), if !handlers.is_empty() => {}
                    }
                }

                handlers.abort_all();
                while handlers.join_next().await.is_some() {}
            });

            Self {
                addr,
                shutdown,
                task: Some(task),
            }
        }

        async fn shutdown(mut self) {
            let _ = self.shutdown.send(true);
            if let Some(task) = self.task.take() {
                timeout(TEST_WAIT, task)
                    .await
                    .expect("server task did not stop")
                    .expect("server task panicked");
            }
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            let _ = self.shutdown.send(true);
        }
    }

    type ConsumedObjects = Arc<Mutex<Vec<(usize, Vec<u8>)>>>;

    struct RecordingConsumer {
        consumed: ConsumedObjects,
    }

    impl RecordingConsumer {
        fn new() -> (Self, ConsumedObjects) {
            let consumed = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    consumed: Arc::clone(&consumed),
                },
                consumed,
            )
        }
    }

    impl ObjectConsumer for RecordingConsumer {
        fn consume(
            &self,
            index: usize,
            bytes: Bytes,
        ) -> Pin<Box<dyn Future<Output = Result<(), DownloadError>> + Send + '_>> {
            let consumed = Arc::clone(&self.consumed);
            Box::pin(async move {
                consumed.lock().unwrap().push((index, bytes.to_vec()));
                Ok(())
            })
        }
    }

    fn fast_timeouts() -> TimeoutPolicy {
        TimeoutPolicy {
            connect: Duration::from_secs(1),
            response_headers: Duration::from_secs(2),
            read_idle: Duration::from_secs(2),
        }
    }

    fn retry_policy(max_attempts: u32) -> RetryPolicy {
        RetryPolicy {
            max_attempts,
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(20),
            jitter_percent: 0,
        }
    }

    fn test_client(addr: SocketAddr, retry_policy: RetryPolicy) -> RetryingHttpClient {
        let origin = format!("http://{addr}");
        let policy = UrlPolicy::builder()
            .allow_loopback_for_tests(&origin)
            .unwrap()
            .allow_query(true)
            .build()
            .unwrap();
        let transport = HttpTransport::new(
            policy,
            IpAddressPolicy::loopback_for_tests(),
            fast_timeouts(),
        )
        .unwrap();
        RetryingHttpClient::new(transport, retry_policy).unwrap()
    }

    fn loopback_url(addr: SocketAddr, path: &str) -> Url {
        Url::parse(&format!("http://{addr}{path}")).unwrap()
    }

    fn spec(addr: SocketAddr, path: &str, headers: HeaderMap, limit: u64) -> HttpObjectSpec {
        HttpObjectSpec::new(loopback_url(addr, path), headers, limit).unwrap()
    }

    async fn read_request_head(stream: &mut TcpStream) -> String {
        let mut data = Vec::with_capacity(1024);
        let mut buffer = [0_u8; 1024];

        loop {
            let read = timeout(TEST_WAIT, stream.read(&mut buffer))
                .await
                .expect("timed out reading request headers")
                .expect("failed to read request headers");
            assert!(read > 0, "connection closed before request headers");
            data.extend_from_slice(&buffer[..read]);
            assert!(data.len() <= 64 * 1024, "request headers are too large");

            if let Some(index) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                data.truncate(index + 4);
                return String::from_utf8(data).expect("request headers must be UTF-8");
            }
        }
    }

    fn request_target(request: &str) -> &str {
        request
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .expect("request line must include a target")
    }

    fn request_header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
        request.lines().skip(1).find_map(|line| {
            let (header_name, value) = line.split_once(':')?;
            header_name
                .eq_ignore_ascii_case(name)
                .then_some(value.trim())
        })
    }

    fn response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut head = format!("HTTP/1.1 {status}\r\n");
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));

        let mut response = head.into_bytes();
        response.extend_from_slice(body);
        response
    }

    async fn write_response(stream: &mut TcpStream, response: &[u8]) {
        stream.write_all(response).await.unwrap();
        stream.flush().await.unwrap();
    }

    #[tokio::test]
    async fn multi_object_batch_preserves_headers_and_consumer_bytes() {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let server = TestServer::spawn({
            let requests = Arc::clone(&requests);
            move |mut stream| {
                let requests = Arc::clone(&requests);
                async move {
                    let head = read_request_head(&mut stream).await;
                    requests.lock().unwrap().push(head.clone());
                    let target = request_target(&head);

                    match target {
                        "/first?token=private-query" => {
                            write_response(&mut stream, &response("200 OK", &[], b"alpha")).await;
                        }
                        "/second" => {
                            write_response(&mut stream, &response("200 OK", &[], b"beta")).await;
                        }
                        _ => {
                            write_response(
                                &mut stream,
                                &response("404 Not Found", &[], b"unexpected"),
                            )
                            .await;
                        }
                    }
                }
            }
        })
        .await;

        let mut first_headers = HeaderMap::new();
        first_headers.insert("x-object-name", HeaderValue::from_static("first"));
        first_headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer placeholder-secret"),
        );
        let mut second_headers = HeaderMap::new();
        second_headers.insert("x-object-name", HeaderValue::from_static("second"));

        let first = spec(server.addr, "/first?token=private-query", first_headers, 64);
        let debug = format!("{first:?}");
        assert!(!debug.contains("private-query"));
        assert!(!debug.contains("placeholder-secret"));

        let (consumer, consumed) = RecordingConsumer::new();
        let progress = ProgressTracker::new();

        let report = timeout(
            TEST_WAIT,
            run_http_object_batch(
                test_client(server.addr, retry_policy(2)),
                vec![first, spec(server.addr, "/second", second_headers, 64)],
                consumer,
                ObjectBatchOptions { max_in_flight: 2 },
                ControlToken::new(),
                progress.clone(),
            ),
        )
        .await
        .expect("batch should finish")
        .expect("batch should succeed");

        assert_eq!(report.completed_objects, 2);
        assert_eq!(report.completed_bytes, 9);

        let snapshot = progress.snapshot();
        assert_eq!(snapshot.stage, ProgressStage::Completed);
        assert_eq!(snapshot.completed_bytes, 9);
        assert_eq!(snapshot.active_connections, 0);

        let mut consumed = consumed.lock().unwrap().clone();
        consumed.sort_by_key(|(index, _)| *index);
        assert_eq!(
            consumed,
            vec![(0, b"alpha".to_vec()), (1, b"beta".to_vec())]
        );

        let requests = requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 2);
        let first_request = requests
            .iter()
            .find(|request| request_target(request) == "/first?token=private-query")
            .expect("first request should be observed");
        assert_eq!(
            request_header(first_request, "x-object-name"),
            Some("first")
        );
        assert_eq!(
            request_header(first_request, "authorization"),
            Some("Bearer placeholder-secret")
        );
        assert_eq!(
            request_header(first_request, "accept-encoding"),
            Some("identity")
        );

        let second_request = requests
            .iter()
            .find(|request| request_target(request) == "/second")
            .expect("second request should be observed");
        assert_eq!(
            request_header(second_request, "x-object-name"),
            Some("second")
        );

        server.shutdown().await;
    }

    #[tokio::test]
    async fn retryable_503_is_retried_by_the_retrying_http_client() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let server = TestServer::spawn({
            let attempts = Arc::clone(&attempts);
            move |mut stream| {
                let attempts = Arc::clone(&attempts);
                async move {
                    let head = read_request_head(&mut stream).await;
                    assert_eq!(request_target(&head), "/retry");
                    let attempt = attempts.fetch_add(1, Ordering::SeqCst);
                    if attempt == 0 {
                        write_response(
                            &mut stream,
                            &response("503 Service Unavailable", &[("Retry-After", "0")], b""),
                        )
                        .await;
                    } else {
                        write_response(&mut stream, &response("200 OK", &[], b"recovered")).await;
                    }
                }
            }
        })
        .await;

        let (consumer, consumed) = RecordingConsumer::new();
        let progress = ProgressTracker::new();
        let report = timeout(
            TEST_WAIT,
            run_http_object_batch(
                test_client(server.addr, retry_policy(2)),
                vec![spec(server.addr, "/retry", HeaderMap::new(), 64)],
                consumer,
                ObjectBatchOptions { max_in_flight: 1 },
                ControlToken::new(),
                progress.clone(),
            ),
        )
        .await
        .expect("batch should finish")
        .expect("batch should succeed after retry");

        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(report.completed_objects, 1);
        assert_eq!(report.completed_bytes, 9);
        assert_eq!(
            consumed.lock().unwrap().as_slice(),
            &[(0, b"recovered".to_vec())]
        );
        assert_eq!(progress.snapshot().stage, ProgressStage::Completed);
        assert_eq!(progress.snapshot().active_connections, 0);

        server.shutdown().await;
    }

    #[tokio::test]
    async fn not_found_fails_fast_without_fetching_later_objects() {
        let requests = Arc::new(AtomicUsize::new(0));
        let server = TestServer::spawn({
            let requests = Arc::clone(&requests);
            move |mut stream| {
                let requests = Arc::clone(&requests);
                async move {
                    let head = read_request_head(&mut stream).await;
                    requests.fetch_add(1, Ordering::SeqCst);
                    match request_target(&head) {
                        "/missing" => {
                            write_response(&mut stream, &response("404 Not Found", &[], b"")).await;
                        }
                        "/unexpected" => {
                            write_response(&mut stream, &response("200 OK", &[], b"extra")).await;
                        }
                        _ => {
                            write_response(
                                &mut stream,
                                &response("500 Internal Server Error", &[], b""),
                            )
                            .await;
                        }
                    }
                }
            }
        })
        .await;

        let (consumer, consumed) = RecordingConsumer::new();
        let progress = ProgressTracker::new();
        let error = timeout(
            TEST_WAIT,
            run_http_object_batch(
                test_client(server.addr, retry_policy(2)),
                vec![
                    spec(server.addr, "/missing", HeaderMap::new(), 64),
                    spec(server.addr, "/unexpected", HeaderMap::new(), 64),
                ],
                consumer,
                ObjectBatchOptions { max_in_flight: 1 },
                ControlToken::new(),
                progress.clone(),
            ),
        )
        .await
        .expect("batch should finish")
        .expect_err("404 must fail the batch");

        assert_eq!(error.kind(), DownloadErrorKind::NotFound);
        assert_eq!(error.reason_code(), "http_status_not_found");
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        assert!(consumed.lock().unwrap().is_empty());
        assert_eq!(progress.snapshot().stage, ProgressStage::Failed);
        assert_eq!(progress.snapshot().completed_bytes, 0);
        assert_eq!(progress.snapshot().active_connections, 0);

        server.shutdown().await;
    }

    #[tokio::test]
    async fn per_object_body_limit_is_enforced() {
        let server = TestServer::spawn(|mut stream| async move {
            let _ = read_request_head(&mut stream).await;
            write_response(
                &mut stream,
                &response("200 OK", &[], b"0123456789-oversized"),
            )
            .await;
        })
        .await;

        let (consumer, consumed) = RecordingConsumer::new();
        let progress = ProgressTracker::new();
        let error = timeout(
            TEST_WAIT,
            run_http_object_batch(
                test_client(server.addr, retry_policy(2)),
                vec![spec(server.addr, "/large", HeaderMap::new(), 8)],
                consumer,
                ObjectBatchOptions { max_in_flight: 1 },
                ControlToken::new(),
                progress.clone(),
            ),
        )
        .await
        .expect("batch should finish")
        .expect_err("body limit must reject the object");

        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "body_limit_exceeded");
        assert!(consumed.lock().unwrap().is_empty());
        assert_eq!(progress.snapshot().stage, ProgressStage::Failed);
        assert_eq!(progress.snapshot().active_connections, 0);

        server.shutdown().await;
    }

    #[tokio::test]
    async fn cancellation_interrupts_a_blocked_request_and_cleans_up_progress() {
        let request_seen = Arc::new(Notify::new());
        let server = TestServer::spawn({
            let request_seen = Arc::clone(&request_seen);
            move |mut stream| {
                let request_seen = Arc::clone(&request_seen);
                async move {
                    let _ = read_request_head(&mut stream).await;
                    request_seen.notify_one();
                    pending::<()>().await;
                }
            }
        })
        .await;

        let (consumer, consumed) = RecordingConsumer::new();
        let progress = ProgressTracker::new();
        let control = ControlToken::new();
        let batch = tokio::spawn(run_http_object_batch(
            test_client(server.addr, retry_policy(2)),
            vec![spec(server.addr, "/blocked", HeaderMap::new(), 64)],
            consumer,
            ObjectBatchOptions { max_in_flight: 1 },
            control.clone(),
            progress.clone(),
        ));

        timeout(TEST_WAIT, request_seen.notified())
            .await
            .expect("request should reach the local server");
        assert_eq!(progress.snapshot().active_connections, 1);

        control.cancel();
        let error = timeout(TEST_WAIT, batch)
            .await
            .expect("cancelled batch should finish")
            .expect("batch task should not panic")
            .expect_err("cancellation must return an error");

        assert_eq!(error.kind(), DownloadErrorKind::Cancelled);
        assert_eq!(error.reason_code(), OPERATION_CANCELLED);
        assert!(consumed.lock().unwrap().is_empty());
        assert_eq!(progress.snapshot().stage, ProgressStage::Failed);
        assert_eq!(progress.snapshot().active_connections, 0);

        server.shutdown().await;
    }

    #[tokio::test]
    async fn empty_batch_completes_without_network_or_consumer_work() {
        let requests = Arc::new(AtomicUsize::new(0));
        let server = TestServer::spawn({
            let requests = Arc::clone(&requests);
            move |mut stream| {
                let requests = Arc::clone(&requests);
                async move {
                    let _ = read_request_head(&mut stream).await;
                    requests.fetch_add(1, Ordering::SeqCst);
                    write_response(&mut stream, &response("200 OK", &[], b"unexpected")).await;
                }
            }
        })
        .await;

        let (consumer, consumed) = RecordingConsumer::new();
        let progress = ProgressTracker::new();
        let report = timeout(
            TEST_WAIT,
            run_http_object_batch(
                test_client(server.addr, retry_policy(2)),
                Vec::new(),
                consumer,
                ObjectBatchOptions { max_in_flight: 2 },
                ControlToken::new(),
                progress.clone(),
            ),
        )
        .await
        .expect("empty batch should finish")
        .expect("empty batch should succeed");

        assert_eq!(report, BatchReport::default());
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        assert!(consumed.lock().unwrap().is_empty());
        assert_eq!(progress.snapshot().stage, ProgressStage::Completed);
        assert_eq!(progress.snapshot().completed_bytes, 0);
        assert_eq!(progress.snapshot().active_connections, 0);

        server.shutdown().await;
    }

    #[test]
    fn zero_body_limit_is_rejected_without_leaking_input() {
        let url = Url::parse("http://127.0.0.1:1/private?token=secret").unwrap();
        let error = HttpObjectSpec::new(url, HeaderMap::new(), 0).unwrap_err();

        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), MAX_BODY_BYTES_ZERO);
        assert!(!error.to_string().contains("secret"));
        assert!(!error.to_string().contains("127.0.0.1"));
    }

    #[tokio::test]
    async fn out_of_bounds_index_is_a_sanitized_input_error() {
        let requests = Arc::new(AtomicUsize::new(0));
        let server = TestServer::spawn({
            let requests = Arc::clone(&requests);
            move |mut stream| {
                let requests = Arc::clone(&requests);
                async move {
                    let _ = read_request_head(&mut stream).await;
                    requests.fetch_add(1, Ordering::SeqCst);
                    write_response(&mut stream, &response("200 OK", &[], b"unexpected")).await;
                }
            }
        })
        .await;

        let fetcher = HttpObjectFetcher::new(
            test_client(server.addr, retry_policy(1)),
            vec![spec(server.addr, "/only", HeaderMap::new(), 16)],
            ControlToken::new(),
        )
        .unwrap();
        let debug = format!("{fetcher:?}");
        assert!(!debug.contains("127.0.0.1"));
        assert_eq!(fetcher.object_count(), 1);
        assert!(!fetcher.is_empty());

        let error = timeout(TEST_WAIT, fetcher.fetch(1))
            .await
            .expect("out-of-bounds fetch should be immediate")
            .expect_err("out-of-bounds fetch must fail");

        assert_eq!(error.kind(), DownloadErrorKind::Input);
        assert_eq!(error.reason_code(), INDEX_OUT_OF_BOUNDS);
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        server.shutdown().await;
    }
}
