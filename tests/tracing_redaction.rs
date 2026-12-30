use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use downpour::{
    ControlToken, DownloadConfig, DownloadError, Downloader, FileDownloadRequest, HeaderMap,
    HeaderValue, HttpObjectSpec, ObjectBatchOptions, ObjectConsumer, ProgressTracker, Url,
    UrlPolicy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Subscriber;
use tracing::{Event, Metadata};

const TEST_WAIT: Duration = Duration::from_secs(3);
const URL_SECRET: &str = "URL_SECRET_49f6842c";
const HEADER_SECRET: &str = "HEADER_SECRET_0bdb42c7";
const PATH_SECRET: &str = "PATH_SECRET_a381b9d0";

#[derive(Clone, Default)]
struct CaptureSubscriber {
    lines: Arc<Mutex<Vec<String>>>,
    next_span_id: Arc<AtomicU64>,
}

impl CaptureSubscriber {
    fn contents(&self) -> String {
        self.lines.lock().expect("capture lock poisoned").join("\n")
    }

    fn push(&self, line: String) {
        self.lines.lock().expect("capture lock poisoned").push(line);
    }
}

struct FieldVisitor {
    line: String,
}

impl FieldVisitor {
    fn new(line: String) -> Self {
        Self { line }
    }
}

impl Visit for FieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.line, " {}={value:?}", field.name());
    }
}

impl Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut visitor = FieldVisitor::new(format!(
            "span {} {}",
            span.metadata().level(),
            span.metadata().name()
        ));
        span.record(&mut visitor);
        self.push(visitor.line);
        let id = self.next_span_id.fetch_add(1, Ordering::Relaxed) + 1;
        Id::from_u64(id)
    }

    fn record(&self, _span: &Id, values: &Record<'_>) {
        let mut visitor = FieldVisitor::new("span-record".to_owned());
        values.record(&mut visitor);
        self.push(visitor.line);
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = FieldVisitor::new(format!(
            "event {} {}",
            event.metadata().level(),
            event.metadata().target()
        ));
        event.record(&mut visitor);
        self.push(visitor.line);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[derive(Clone, Default)]
struct CollectConsumer {
    received: Arc<Mutex<Vec<u8>>>,
}

impl ObjectConsumer for CollectConsumer {
    fn consume(
        &self,
        _index: usize,
        bytes: downpour::Bytes,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), DownloadError>> + Send + '_>>
    {
        let received = Arc::clone(&self.received);
        Box::pin(async move {
            received
                .lock()
                .expect("receive lock poisoned")
                .extend_from_slice(&bytes);
            Ok(())
        })
    }
}

async fn read_request_head(stream: &mut TcpStream) {
    let mut request = Vec::new();
    let mut buffer = [0_u8; 512];
    loop {
        let read = timeout(TEST_WAIT, stream.read(&mut buffer))
            .await
            .expect("request read timed out")
            .expect("request read failed");
        assert!(read > 0, "connection closed before request headers");
        request.extend_from_slice(&buffer[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            return;
        }
    }
}

async fn spawn_responses(
    responses: Vec<&'static str>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let address = listener.local_addr().expect("listener address");
    let server = tokio::spawn(async move {
        for response in responses {
            let (mut stream, _) = listener.accept().await.expect("accept request");
            read_request_head(&mut stream).await;
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write response");
            stream.flush().await.expect("flush response");
            stream.shutdown().await.expect("close response");
        }
    });
    (address, server)
}

fn loopback_policy(address: std::net::SocketAddr) -> UrlPolicy {
    UrlPolicy::builder()
        .allow_loopback_for_tests(&format!("http://{address}"))
        .expect("allow loopback origin")
        .allow_query(true)
        .build()
        .expect("build policy without secrets")
}

fn sensitive_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_static("Bearer HEADER_SECRET_0bdb42c7"),
    );
    headers.insert("x-private-token", HeaderValue::from_static(HEADER_SECRET));
    headers
}

#[test]
fn file_request_debug_output_redacts_urls_and_paths() {
    let url = Url::parse(&format!(
        "https://example.com/{PATH_SECRET}?token={URL_SECRET}"
    ))
    .expect("valid secret URL");
    let request = FileDownloadRequest::new(
        [url],
        format!("C:/private/{PATH_SECRET}/download.part"),
        format!("C:/private/{PATH_SECRET}/download.bin"),
    );

    let debug = format!("{request:?}");
    assert!(!debug.contains(URL_SECRET), "{debug}");
    assert!(!debug.contains(PATH_SECRET), "{debug}");
    assert!(debug.contains("source_count: 1"), "{debug}");
}

#[tokio::test(flavor = "current_thread")]
async fn tracing_captures_retry_and_success_without_leaking_secrets() {
    let (address, server) = spawn_responses(vec![
        "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    ])
    .await;
    let url = Url::parse(&format!(
        "http://{address}/{PATH_SECRET}?token={URL_SECRET}"
    ))
    .expect("valid secret URL");
    let spec = HttpObjectSpec::new(url, sensitive_headers(), 16).expect("valid object spec");
    let debug_spec = format!("{spec:?}");
    assert!(!debug_spec.contains(URL_SECRET));
    assert!(!debug_spec.contains(HEADER_SECRET));

    let config = DownloadConfig::default();
    let downloader = Downloader::new(loopback_policy(address), config).expect("build downloader");
    let control = ControlToken::new();
    let progress = ProgressTracker::new();
    let consumer = CollectConsumer::default();

    let capture = CaptureSubscriber::default();
    let guard = tracing::subscriber::set_default(capture.clone());
    let report = timeout(
        TEST_WAIT,
        downloader.download_objects(
            vec![spec],
            consumer.clone(),
            ObjectBatchOptions::default(),
            &control,
            &progress,
        ),
    )
    .await
    .expect("batch timed out")
    .expect("batch succeeds after retry");
    drop(guard);

    assert_eq!(report.completed_objects, 1);
    assert_eq!(report.completed_bytes, 2);
    assert_eq!(
        consumer.received.lock().expect("receive lock").as_slice(),
        b"ok"
    );
    server.await.expect("server task panicked");

    let output = capture.contents();
    assert!(output.contains("downpour_http_request"), "{output}");
    assert!(output.contains("retrying after HTTP status"), "{output}");
    assert!(!output.contains(URL_SECRET), "{output}");
    assert!(!output.contains(HEADER_SECRET), "{output}");
    assert!(!output.contains(PATH_SECRET), "{output}");
}

#[tokio::test(flavor = "current_thread")]
async fn tracing_and_errors_redact_failed_requests() {
    let (address, server) = spawn_responses(vec![
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    ])
    .await;
    let url = Url::parse(&format!(
        "http://{address}/{PATH_SECRET}?token={URL_SECRET}"
    ))
    .expect("valid secret URL");
    let spec = HttpObjectSpec::new(url, sensitive_headers(), 16).expect("valid object spec");
    let downloader =
        Downloader::new(loopback_policy(address), DownloadConfig::default()).expect("downloader");
    let control = ControlToken::new();
    let progress = ProgressTracker::new();
    let consumer = CollectConsumer::default();

    let capture = CaptureSubscriber::default();
    let guard = tracing::subscriber::set_default(capture.clone());
    let error = timeout(
        TEST_WAIT,
        downloader.download_objects(
            vec![spec],
            consumer,
            ObjectBatchOptions::default(),
            &control,
            &progress,
        ),
    )
    .await
    .expect("batch timed out")
    .expect_err("403 must fail the batch");
    drop(guard);

    server.await.expect("server task panicked");
    assert_eq!(error.kind(), downpour::DownloadErrorKind::Permission);
    assert_eq!(error.reason_code(), "http_status_forbidden");
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(URL_SECRET), "{rendered}");
    assert!(!rendered.contains(HEADER_SECRET), "{rendered}");
    assert!(!rendered.contains(PATH_SECRET), "{rendered}");

    let output = capture.contents();
    assert!(output.contains("transport response"), "{output}");
    assert!(!output.contains(URL_SECRET), "{output}");
    assert!(!output.contains(HEADER_SECRET), "{output}");
    assert!(!output.contains(PATH_SECRET), "{output}");
}
