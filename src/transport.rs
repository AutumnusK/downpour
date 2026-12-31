//! HTTP transport with strict URL, origin, and resolved-address policies.
//!
//! [`HttpTransport`] uses rustls, HTTP/1.1, and a custom resolver that checks
//! every address returned by [`tokio::net::lookup_host`] against an
//! `IpAddressPolicy` before reqwest connects. Redirects, automatic response
//! decompression, and system or environment proxies are disabled.
//!
//! The resolver returns only validated socket addresses, so reqwest connects
//! to the exact addresses that passed policy validation and does not resolve a
//! host name again. Production [`UrlPolicy`] values reject IP literals; the
//! transport also validates literal hosts against the configured IP policy.
//!
//! Errors are sanitized [`DownloadError`] values with stable reason codes. URLs,
//! host names, addresses, headers, credentials, upstream messages, and tokens
//! are never included in errors or tracing fields. The transport does not
//! install a tracing subscriber.
use std::error::Error as StdError;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use reqwest::StatusCode;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{
    ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, HOST, HeaderMap, HeaderValue,
    TRANSFER_ENCODING,
};
use tokio::time::timeout;
use tracing::Instrument;
use url::Url;

use crate::config::TimeoutPolicy;
use crate::error::{DownloadError, DownloadErrorKind};
use crate::ip_policy::{IpAddressPolicy, ResolvedAddressError};
use crate::policy::{PolicyError, UrlPolicy};

const IDENTITY_ENCODING: &str = "identity";
const SMALL_BODY_PREALLOC_BYTES: u64 = 64 * 1024;
const MAX_RESOLVED_ADDRESSES: usize = 64;

/// Resolves host names once and returns only policy-approved socket addresses.
#[derive(Clone, Copy, Debug)]
struct PolicyDnsResolver {
    policy: IpAddressPolicy,
}

impl PolicyDnsResolver {
    const fn new(policy: IpAddressPolicy) -> Self {
        Self { policy }
    }
}

impl Resolve for PolicyDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let policy = self.policy;

        Box::pin(async move {
            let resolved = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|_| {
                    boxed_error(DownloadError::new(
                        DownloadErrorKind::Network,
                        "dns_lookup_failed",
                    ))
                })?;
            let addresses = collect_resolved_addresses(resolved).map_err(boxed_error)?;
            let validated = validate_resolved_addresses(policy, addresses).map_err(boxed_error)?;
            let addrs: Addrs = Box::new(validated.into_iter());
            Ok(addrs)
        })
    }
}

fn boxed_error(error: DownloadError) -> Box<dyn StdError + Send + Sync> {
    Box::new(error)
}

fn collect_resolved_addresses<I>(addresses: I) -> Result<Vec<SocketAddr>, DownloadError>
where
    I: IntoIterator<Item = SocketAddr>,
{
    let mut collected = Vec::new();
    collected.try_reserve(MAX_RESOLVED_ADDRESSES).map_err(|_| {
        DownloadError::new(DownloadErrorKind::Internal, "dns_address_allocation_failed")
    })?;

    for address in addresses {
        if collected.len() == MAX_RESOLVED_ADDRESSES {
            return Err(DownloadError::new(
                DownloadErrorKind::Network,
                "dns_too_many_addresses",
            ));
        }
        collected.push(address);
    }

    Ok(collected)
}

fn validate_resolved_addresses(
    policy: IpAddressPolicy,
    mut addresses: Vec<SocketAddr>,
) -> Result<Vec<SocketAddr>, DownloadError> {
    if addresses.len() > MAX_RESOLVED_ADDRESSES {
        return Err(DownloadError::new(
            DownloadErrorKind::Network,
            "dns_too_many_addresses",
        ));
    }

    let mut ips = Vec::new();
    ips.try_reserve_exact(addresses.len()).map_err(|_| {
        DownloadError::new(DownloadErrorKind::Internal, "dns_address_allocation_failed")
    })?;
    for address in &addresses {
        ips.push(address.ip());
    }
    policy
        .validate_resolved(&ips)
        .map_err(resolved_address_error)?;

    for address in &mut addresses {
        address.set_port(0);
    }

    Ok(addresses)
}

fn validate_url_ip_literal(url: &Url, policy: IpAddressPolicy) -> Result<(), DownloadError> {
    let address = match url.host() {
        Some(url::Host::Ipv4(address)) => IpAddr::V4(address),
        Some(url::Host::Ipv6(address)) => IpAddr::V6(address),
        _ => return Ok(()),
    };

    if policy.allows(address) {
        Ok(())
    } else {
        Err(resolved_address_error(ResolvedAddressError::Disallowed))
    }
}

fn resolved_address_error(error: ResolvedAddressError) -> DownloadError {
    let reason_code = match error {
        ResolvedAddressError::Empty => "dns_no_addresses",
        ResolvedAddressError::Disallowed => "dns_address_disallowed",
    };
    DownloadError::new(DownloadErrorKind::Network, reason_code)
}

/// A reqwest-based HTTP transport with strict URL and IP policies.
///
/// The client uses rustls, HTTP/1.1 only, no redirects, no proxies, and no
/// automatic decompression. Every request starts with
/// `Accept-Encoding: identity`. Normal HTTP responses, including error statuses
/// such as `429` and `503`, are returned to the caller with their headers
/// intact so the retry layer can inspect them.
#[derive(Clone)]
pub struct HttpTransport {
    client: reqwest::Client,
    url_policy: UrlPolicy,
    ip_policy: IpAddressPolicy,
    timeouts: TimeoutPolicy,
}

impl HttpTransport {
    /// Creates a transport from caller-supplied URL, IP, and timeout policies.
    ///
    /// The timeout policy is validated before a client is built. Production
    /// configurations should pair a production [`UrlPolicy`] with a production
    /// IP policy; loopback access is available only through the explicit
    /// test-only constructors in the policy modules.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation error when the timeout policy is invalid,
    /// or an internal error if the HTTP client cannot be constructed.
    pub fn new(
        url_policy: UrlPolicy,
        ip_policy: IpAddressPolicy,
        timeouts: TimeoutPolicy,
    ) -> Result<Self, DownloadError> {
        timeouts.validate()?;

        let mut default_headers = HeaderMap::new();
        default_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static(IDENTITY_ENCODING));

        let client = reqwest::Client::builder()
            .tls_backend_rustls()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .no_decompression()
            .http1_only()
            .https_only(!url_policy.allows_loopback_for_tests())
            .connect_timeout(timeouts.connect)
            .default_headers(default_headers)
            .dns_resolver(PolicyDnsResolver::new(ip_policy))
            .build()
            .map_err(|_| {
                DownloadError::new(DownloadErrorKind::Internal, "http_client_build_failed")
            })?;

        Ok(Self {
            client,
            url_policy,
            ip_policy,
            timeouts,
        })
    }
    /// Sends a bounded GET request.
    ///
    /// The URL is validated against [`UrlPolicy`] before any network I/O. The
    /// returned [`TransportResponse`] exposes the status and headers and streams
    /// the body through [`TransportResponse::next_chunk`]. `max_body_bytes`
    /// caps the entire body, including responses without a `Content-Length`
    /// header.
    ///
    /// Caller-supplied headers are forwarded for authentication, range, and
    /// validator hooks. Any caller-supplied `Accept-Encoding` is replaced with
    /// `identity` so byte ranges retain their wire meaning. Caller-supplied
    /// `Host`, `Content-Length`, and `Transfer-Encoding` headers are discarded
    /// so the validated URL authority and GET framing remain authoritative.
    /// Response redirects and non-identity `Content-Encoding` values are
    /// rejected.
    ///
    /// Normal HTTP statuses are returned as a [`TransportResponse`] even when
    /// they are `4xx` or `5xx`. The header timeout applies to one attempt from
    /// request start until response headers arrive. Body reads use the
    /// configured idle timeout per [`TransportResponse::next_chunk`] call.
    ///
    /// # Errors
    ///
    /// Returns sanitized errors for policy rejection, DNS lookup or address
    /// rejection, timeout, connection failure, blocked redirects, unsupported
    /// content encoding, and body-size violations. Error values and tracing
    /// fields never contain URLs, host names, addresses, headers, or tokens.
    pub async fn get(
        &self,
        url: &Url,
        headers: HeaderMap,
        max_body_bytes: u64,
    ) -> Result<TransportResponse, DownloadError> {
        self.url_policy.validate(url).map_err(map_policy_error)?;
        validate_url_ip_literal(url, self.ip_policy)?;

        let started = Instant::now();
        let request_span = tracing::debug_span!(
            "downpour_http_request",
            component = "downpour",
            stage = "request"
        );
        let request_url: Url = url.clone();
        let request_headers = prepare_request_headers(headers);
        let send_result = async move {
            let request = self.client.get(request_url).headers(request_headers);
            match timeout(self.timeouts.response_headers, request.send()).await {
                Ok(Ok(response)) => Ok(response),
                Ok(Err(error)) => Err(map_reqwest_error(&error)),
                Err(_) => Err(DownloadError::new(
                    DownloadErrorKind::Timeout,
                    "http_response_headers_timeout",
                )),
            }
        }
        .instrument(request_span)
        .await;

        let response = match send_result {
            Ok(response) => response,
            Err(error) => {
                tracing::debug!(
                    component = "downpour",
                    stage = "error",
                    duration_ms = elapsed_millis(started),
                    "transport request failed"
                );
                return Err(error);
            }
        };

        let status = response.status();
        if let Err(error) = validate_response(&response, max_body_bytes) {
            tracing::debug!(
                component = "downpour",
                stage = "rejected",
                status = status.as_u16(),
                duration_ms = elapsed_millis(started),
                "transport response rejected"
            );
            return Err(error);
        }

        tracing::debug!(
            component = "downpour",
            stage = "response",
            status = status.as_u16(),
            duration_ms = elapsed_millis(started),
            "transport response received"
        );

        Ok(TransportResponse::new(
            response,
            max_body_bytes,
            self.timeouts.read_idle,
        ))
    }
}

/// A streaming HTTP response with status, headers, and bounded body reads.
///
/// The wrapper never buffers the complete body unless the caller invokes
/// [`read_body_limited`](Self::read_body_limited). Each call to
/// [`next_chunk`](Self::next_chunk) enforces the configured idle timeout and
/// the explicit maximum body byte limit.
pub struct TransportResponse {
    response: reqwest::Response,
    max_body_bytes: u64,
    read_idle: Duration,
    bytes_read: u64,
    terminal_error: Option<DownloadError>,
}

impl TransportResponse {
    fn new(response: reqwest::Response, max_body_bytes: u64, read_idle: Duration) -> Self {
        Self {
            response,
            max_body_bytes,
            read_idle,
            bytes_read: 0,
            terminal_error: None,
        }
    }

    /// Returns the response status code.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.response.status()
    }

    /// Returns all response headers.
    #[must_use]
    pub fn headers(&self) -> &HeaderMap {
        self.response.headers()
    }

    /// Returns the declared response body length, when available.
    #[must_use]
    pub fn content_length(&self) -> Option<u64> {
        self.response.content_length()
    }

    /// Returns the maximum body size accepted for this response.
    #[cfg(test)]
    #[must_use]
    pub const fn max_body_bytes(&self) -> u64 {
        self.max_body_bytes
    }

    /// Returns the number of body bytes already yielded to the caller.
    #[cfg(test)]
    #[must_use]
    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Reads the next non-empty body chunk.
    ///
    /// Each call waits at most the configured idle timeout. A chunk that would
    /// push the cumulative body size past the response limit is rejected before
    /// any of its bytes are yielded. After an error, the response is terminal
    /// and later calls return the same error without reading more data.
    ///
    /// # Errors
    ///
    /// Returns a sanitized timeout, network, or body-size validation error.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, DownloadError> {
        if let Some(error) = self.terminal_error {
            return Err(error);
        }

        loop {
            let next = match timeout(self.read_idle, self.response.chunk()).await {
                Ok(Ok(next)) => next,
                Ok(Err(error)) => {
                    let error = map_body_read_error(&error);
                    self.terminal_error = Some(error);
                    return Err(error);
                }
                Err(_) => {
                    let error =
                        DownloadError::new(DownloadErrorKind::Timeout, "http_body_idle_timeout");
                    self.terminal_error = Some(error);
                    return Err(error);
                }
            };

            let Some(chunk) = next else {
                return Ok(None);
            };
            if chunk.is_empty() {
                continue;
            }

            let chunk_len = match u64::try_from(chunk.len()) {
                Ok(length) => length,
                Err(_) => {
                    let error = body_limit_error();
                    self.terminal_error = Some(error);
                    return Err(error);
                }
            };
            let Some(total) = self.bytes_read.checked_add(chunk_len) else {
                let error = body_limit_error();
                self.terminal_error = Some(error);
                return Err(error);
            };
            if total > self.max_body_bytes {
                let error = body_limit_error();
                self.terminal_error = Some(error);
                return Err(error);
            }

            self.bytes_read = total;
            return Ok(Some(chunk));
        }
    }

    /// Buffers a small response body under an explicit byte ceiling.
    ///
    /// This helper is intended for metadata, manifests, and short error pages.
    /// It consumes the response and reads at most
    /// `min(self.max_body_bytes(), max_bytes)` bytes. Larger bodies fail with a
    /// body-limit validation error. Memory use stays bounded by that ceiling.
    ///
    /// # Errors
    ///
    /// Returns the same sanitized timeout, network, and body-limit errors as
    /// [`next_chunk`](Self::next_chunk).
    pub async fn read_body_limited(mut self, max_bytes: u64) -> Result<Bytes, DownloadError> {
        let effective_limit = self.max_body_bytes.min(max_bytes);
        if self.bytes_read > effective_limit {
            return Err(body_limit_error());
        }
        self.max_body_bytes = effective_limit;

        let preallocate = self
            .content_length()
            .unwrap_or(0)
            .min(effective_limit)
            .min(SMALL_BODY_PREALLOC_BYTES);
        let mut body = BytesMut::with_capacity(usize::try_from(preallocate).unwrap_or(0));

        while let Some(chunk) = self.next_chunk().await? {
            body.extend_from_slice(&chunk);
        }
        Ok(body.freeze())
    }
}

fn prepare_request_headers(mut headers: HeaderMap) -> HeaderMap {
    headers.remove(ACCEPT_ENCODING);
    headers.remove(HOST);
    headers.remove(CONTENT_LENGTH);
    headers.remove(TRANSFER_ENCODING);
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static(IDENTITY_ENCODING));
    headers
}

fn validate_response(
    response: &reqwest::Response,
    max_body_bytes: u64,
) -> Result<(), DownloadError> {
    if is_redirect_status(response.status()) {
        return Err(DownloadError::new(
            DownloadErrorKind::Unsupported,
            "http_redirect_blocked",
        ));
    }

    if !has_identity_content_encoding(response.headers()) {
        return Err(DownloadError::new(
            DownloadErrorKind::Unsupported,
            "http_content_encoding_unsupported",
        ));
    }

    if response
        .content_length()
        .is_some_and(|length| length > max_body_bytes)
    {
        return Err(body_limit_error());
    }

    Ok(())
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn has_identity_content_encoding(headers: &HeaderMap) -> bool {
    for value in headers.get_all(CONTENT_ENCODING) {
        let Ok(value) = value.to_str() else {
            return false;
        };
        if value
            .split(',')
            .any(|encoding| !encoding.trim().eq_ignore_ascii_case(IDENTITY_ENCODING))
        {
            return false;
        }
    }
    true
}

fn body_limit_error() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Validation, "body_limit_exceeded")
}

fn map_policy_error(error: PolicyError) -> DownloadError {
    let reason_code = match error {
        PolicyError::InvalidUrl => "url_invalid",
        PolicyError::CredentialsNotAllowed => "url_credentials_not_allowed",
        PolicyError::FragmentNotAllowed => "url_fragment_not_allowed",
        PolicyError::UnsupportedScheme => "url_scheme_not_allowed",
        PolicyError::InvalidPort => "url_port_invalid",
        PolicyError::IpLiteralNotAllowed => "url_ip_literal_not_allowed",
        PolicyError::LocalHostNotAllowed => "url_local_host_not_allowed",
        PolicyError::InvalidHost => "url_host_invalid",
        PolicyError::LoopbackRequired => "url_loopback_required",
        PolicyError::OriginNotAllowed => "url_origin_not_allowed",
        PolicyError::PathNotAllowed => "url_path_not_allowed",
        PolicyError::QueryNotAllowed => "url_query_not_allowed",
        PolicyError::EmptyOriginAllowlist => "url_policy_empty",
        PolicyError::DuplicateOrigin => "url_policy_duplicate_origin",
        PolicyError::InvalidPathPrefix => "url_policy_invalid_path_prefix",
    };
    DownloadError::new(DownloadErrorKind::Input, reason_code)
}

fn map_reqwest_error(error: &reqwest::Error) -> DownloadError {
    if let Some(sanitized) = find_sanitized_source(error) {
        return sanitized;
    }
    if error.is_timeout() {
        let reason_code = if error.is_connect() {
            "http_connect_timeout"
        } else {
            "http_request_timeout"
        };
        return DownloadError::new(DownloadErrorKind::Timeout, reason_code);
    }
    if error.is_redirect() {
        return DownloadError::new(DownloadErrorKind::Unsupported, "http_redirect_blocked");
    }
    if error.is_dns() {
        return DownloadError::new(DownloadErrorKind::Network, "dns_lookup_failed");
    }
    if error.is_connect() {
        return DownloadError::new(DownloadErrorKind::Network, "http_connect_failed");
    }
    if error.is_body() || error.is_decode() {
        return DownloadError::new(DownloadErrorKind::Network, "http_body_read_failed");
    }
    if error.is_builder() {
        return DownloadError::new(DownloadErrorKind::Internal, "http_client_build_failed");
    }
    if error.is_request() {
        return DownloadError::new(DownloadErrorKind::Network, "http_request_failed");
    }
    DownloadError::new(DownloadErrorKind::Network, "http_transport_failed")
}

fn map_body_read_error(error: &reqwest::Error) -> DownloadError {
    if let Some(sanitized) = find_sanitized_source(error) {
        return sanitized;
    }
    if error.is_timeout() {
        return DownloadError::new(DownloadErrorKind::Timeout, "http_body_timeout");
    }
    DownloadError::new(DownloadErrorKind::Network, "http_body_read_failed")
}

fn find_sanitized_source(error: &reqwest::Error) -> Option<DownloadError> {
    let mut source = StdError::source(error);
    while let Some(current) = source {
        if let Some(sanitized) = current.downcast_ref::<DownloadError>() {
            return Some(*sanitized);
        }
        source = StdError::source(current);
    }
    None
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    use super::*;
    use crate::config::TimeoutPolicy;
    use crate::error::DownloadErrorKind;
    use crate::ip_policy::IpAddressPolicy;
    use crate::policy::UrlPolicy;

    const TEST_WAIT: Duration = Duration::from_secs(2);

    struct TestServer {
        addr: SocketAddr,
        task: JoinHandle<()>,
    }

    impl TestServer {
        async fn spawn<F, Fut>(handler: F) -> Self
        where
            F: FnOnce(TcpStream) -> Fut + Send + 'static,
            Fut: Future<Output = ()> + Send + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                handler(stream).await;
            });
            Self { addr, task }
        }
    }

    fn fast_timeouts() -> TimeoutPolicy {
        TimeoutPolicy {
            connect: Duration::from_secs(1),
            response_headers: Duration::from_secs(2),
            read_idle: Duration::from_secs(2),
        }
    }

    fn transport_for(addr: SocketAddr, timeouts: TimeoutPolicy) -> HttpTransport {
        let origin = format!("http://{addr}");
        let policy = UrlPolicy::builder()
            .allow_loopback_for_tests(&origin)
            .unwrap()
            .build()
            .unwrap();
        HttpTransport::new(policy, IpAddressPolicy::loopback_for_tests(), timeouts).unwrap()
    }

    fn loopback_url(addr: SocketAddr, path: &str) -> Url {
        Url::parse(&format!("http://{addr}{path}")).unwrap()
    }

    fn expect_error<T>(result: Result<T, DownloadError>) -> DownloadError {
        match result {
            Ok(_) => panic!("expected a download error"),
            Err(error) => error,
        }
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

    fn request_header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
        request.lines().skip(1).find_map(|line| {
            let (header_name, value) = line.split_once(':')?;
            header_name
                .eq_ignore_ascii_case(name)
                .then_some(value.trim())
        })
    }

    async fn write_response(stream: &mut TcpStream, response: &[u8]) {
        stream.write_all(response).await.unwrap();
        stream.flush().await.unwrap();
    }

    #[tokio::test]
    async fn get_preserves_status_headers_and_streams_body() {
        let server = TestServer::spawn(|mut stream| async move {
            let head = read_request_head(&mut stream).await;
            assert!(head.starts_with("GET /release.bin HTTP/1.1\r\n"));
            assert_eq!(request_header(&head, "x-purpose"), Some("transport-test"));
            assert_eq!(
                request_header(&head, "authorization"),
                Some("Bearer test-placeholder")
            );
            assert_eq!(request_header(&head, "accept-encoding"), Some("identity"));
            assert_ne!(request_header(&head, "host"), Some("evil.invalid"));
            assert_ne!(request_header(&head, "content-length"), Some("999"));

            write_response(
                &mut stream,
                concat!(
                    "HTTP/1.1 206 Partial Content\r\n",
                    "Content-Length: 11\r\n",
                    "Content-Range: bytes 0-10/11\r\n",
                    "X-Transport: ready\r\n",
                    "Connection: close\r\n",
                    "\r\n",
                    "hello world"
                )
                .as_bytes(),
            )
            .await;
        })
        .await;

        let transport = transport_for(server.addr, fast_timeouts());
        let mut headers = HeaderMap::new();
        headers.insert("x-purpose", HeaderValue::from_static("transport-test"));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer test-placeholder"),
        );
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        headers.insert(HOST, HeaderValue::from_static("evil.invalid"));
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("999"));

        let url = loopback_url(server.addr, "/release.bin");
        let mut response = transport.get(&url, headers, 64).await.unwrap();

        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response
                .headers()
                .get("x-transport")
                .unwrap()
                .to_str()
                .unwrap(),
            "ready"
        );
        assert_eq!(
            response
                .headers()
                .get("content-range")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes 0-10/11"
        );
        assert_eq!(response.content_length(), Some(11));
        assert_eq!(response.max_body_bytes(), 64);

        let mut body = Vec::new();
        while let Some(chunk) = response.next_chunk().await.unwrap() {
            assert!(!chunk.is_empty());
            body.extend_from_slice(&chunk);
        }

        assert_eq!(body, b"hello world");
        assert_eq!(response.bytes_read(), 11);
        server.task.await.unwrap();
    }

    #[tokio::test]
    async fn normal_error_statuses_are_returned_for_the_retry_layer() {
        let server = TestServer::spawn(|mut stream| async move {
            let _ = read_request_head(&mut stream).await;
            write_response(
                &mut stream,
                concat!(
                    "HTTP/1.1 503 Service Unavailable\r\n",
                    "Content-Length: 0\r\n",
                    "Retry-After: 2\r\n",
                    "X-Reason: busy\r\n",
                    "Connection: close\r\n",
                    "\r\n"
                )
                .as_bytes(),
            )
            .await;
        })
        .await;

        let transport = transport_for(server.addr, fast_timeouts());
        let url = loopback_url(server.addr, "/busy");
        let mut response = transport.get(&url, HeaderMap::new(), 64).await.unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get("retry-after")
                .unwrap()
                .to_str()
                .unwrap(),
            "2"
        );
        assert!(response.next_chunk().await.unwrap().is_none());
        server.task.await.unwrap();
    }

    #[tokio::test]
    async fn bounded_read_helper_collects_a_small_body() {
        let server = TestServer::spawn(|mut stream| async move {
            let _ = read_request_head(&mut stream).await;
            let body = b"small-body";
            let mut response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            response.extend_from_slice(body);
            write_response(&mut stream, &response).await;
        })
        .await;

        let transport = transport_for(server.addr, fast_timeouts());
        let url = loopback_url(server.addr, "/metadata");
        let response = transport.get(&url, HeaderMap::new(), 64).await.unwrap();

        let body = response.read_body_limited(32).await.unwrap();
        assert_eq!(&body[..], b"small-body");
        server.task.await.unwrap();
    }

    #[tokio::test]
    async fn known_content_length_over_limit_is_rejected_immediately() {
        let server = TestServer::spawn(|mut stream| async move {
            let _ = read_request_head(&mut stream).await;
            write_response(
                &mut stream,
                concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Length: 8\r\n",
                    "Connection: close\r\n",
                    "\r\n",
                    "12345678"
                )
                .as_bytes(),
            )
            .await;
        })
        .await;

        let transport = transport_for(server.addr, fast_timeouts());
        let url = loopback_url(server.addr, "/too-large");
        let error = expect_error(transport.get(&url, HeaderMap::new(), 4).await);

        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "body_limit_exceeded");
        assert!(!error.to_string().contains("127.0.0.1"));
        server.task.abort();
    }

    #[tokio::test]
    async fn streaming_body_limit_applies_without_content_length() {
        let server = TestServer::spawn(|mut stream| async move {
            let _ = read_request_head(&mut stream).await;
            write_response(
                &mut stream,
                b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n12345678",
            )
            .await;
        })
        .await;

        let transport = transport_for(server.addr, fast_timeouts());
        let url = loopback_url(server.addr, "/streamed-too-large");
        let mut response = transport.get(&url, HeaderMap::new(), 4).await.unwrap();

        let mut received = 0_usize;
        let error = loop {
            match response.next_chunk().await {
                Ok(Some(chunk)) => {
                    received += chunk.len();
                    assert!(received <= 4, "transport yielded bytes above the limit");
                }
                Ok(None) => panic!("oversized response unexpectedly completed"),
                Err(error) => break error,
            }
        };

        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "body_limit_exceeded");
        assert!(received <= 4);
        server.task.abort();
    }

    #[tokio::test]
    async fn bounded_read_helper_applies_a_smaller_ceiling() {
        let server = TestServer::spawn(|mut stream| async move {
            let _ = read_request_head(&mut stream).await;
            write_response(
                &mut stream,
                b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n12345678",
            )
            .await;
        })
        .await;

        let transport = transport_for(server.addr, fast_timeouts());
        let url = loopback_url(server.addr, "/helper-limit");
        let response = transport.get(&url, HeaderMap::new(), 64).await.unwrap();
        let error = expect_error(response.read_body_limited(4).await);

        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "body_limit_exceeded");
        server.task.abort();
    }

    #[tokio::test]
    async fn header_timeout_is_reported_without_request_details() {
        let server = TestServer::spawn(|mut stream| async move {
            let _ = read_request_head(&mut stream).await;
            std::future::pending::<()>().await;
        })
        .await;

        let timeouts = TimeoutPolicy {
            connect: Duration::from_secs(1),
            response_headers: Duration::from_millis(100),
            read_idle: Duration::from_secs(1),
        };
        let transport = transport_for(server.addr, timeouts);
        let url = loopback_url(server.addr, "/private-token-value");
        let error = expect_error(transport.get(&url, HeaderMap::new(), 64).await);

        assert_eq!(error.kind(), DownloadErrorKind::Timeout);
        assert_eq!(error.reason_code(), "http_response_headers_timeout");
        let rendered = error.to_string();
        assert!(!rendered.contains("127.0.0.1"));
        assert!(!rendered.contains("private-token-value"));
        server.task.abort();
    }

    #[tokio::test]
    async fn idle_body_timeout_is_terminal_and_sanitized() {
        let server = TestServer::spawn(|mut stream| async move {
            let _ = read_request_head(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello",
                )
                .await
                .unwrap();
            stream.flush().await.unwrap();
            std::future::pending::<()>().await;
        })
        .await;

        let timeouts = TimeoutPolicy {
            connect: Duration::from_secs(1),
            response_headers: Duration::from_secs(1),
            read_idle: Duration::from_millis(150),
        };
        let transport = transport_for(server.addr, timeouts);
        let url = loopback_url(server.addr, "/stalled-body");
        let mut response = transport.get(&url, HeaderMap::new(), 64).await.unwrap();

        let mut received = Vec::new();
        let error = loop {
            match response.next_chunk().await {
                Ok(Some(chunk)) => received.extend_from_slice(&chunk),
                Ok(None) => panic!("stalled body unexpectedly completed"),
                Err(error) => break error,
            }
        };

        assert_eq!(received, b"hello");
        assert_eq!(error.kind(), DownloadErrorKind::Timeout);
        assert_eq!(error.reason_code(), "http_body_idle_timeout");
        assert!(!error.to_string().contains("127.0.0.1"));
        assert!(!error.to_string().contains("stalled-body"));

        let repeated = expect_error(response.next_chunk().await);
        assert_eq!(repeated, error);
        server.task.abort();
    }

    #[tokio::test]
    async fn redirect_response_is_rejected() {
        let server = TestServer::spawn(|mut stream| async move {
            let _ = read_request_head(&mut stream).await;
            write_response(
                &mut stream,
                concat!(
                    "HTTP/1.1 302 Found\r\n",
                    "Location: http://127.0.0.1:9/private?token=secret\r\n",
                    "Content-Length: 0\r\n",
                    "Connection: close\r\n",
                    "\r\n"
                )
                .as_bytes(),
            )
            .await;
        })
        .await;

        let transport = transport_for(server.addr, fast_timeouts());
        let url = loopback_url(server.addr, "/redirect");
        let error = expect_error(transport.get(&url, HeaderMap::new(), 64).await);

        assert_eq!(error.kind(), DownloadErrorKind::Unsupported);
        assert_eq!(error.reason_code(), "http_redirect_blocked");
        let rendered = error.to_string();
        assert!(!rendered.contains("127.0.0.1"));
        assert!(!rendered.contains("secret"));
        server.task.abort();
    }

    #[tokio::test]
    async fn non_identity_content_encoding_is_rejected() {
        let server = TestServer::spawn(|mut stream| async move {
            let _ = read_request_head(&mut stream).await;
            write_response(
                &mut stream,
                concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Encoding: gzip\r\n",
                    "Content-Length: 4\r\n",
                    "Connection: close\r\n",
                    "\r\n",
                    "data"
                )
                .as_bytes(),
            )
            .await;
        })
        .await;

        let transport = transport_for(server.addr, fast_timeouts());
        let url = loopback_url(server.addr, "/encoded");
        let error = expect_error(transport.get(&url, HeaderMap::new(), 64).await);

        assert_eq!(error.kind(), DownloadErrorKind::Unsupported);
        assert_eq!(error.reason_code(), "http_content_encoding_unsupported");
        server.task.abort();
    }

    #[tokio::test]
    async fn origin_policy_rejects_url_before_network_io() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rejected_addr = listener.local_addr().unwrap();
        let policy = UrlPolicy::builder()
            .allow_loopback_for_tests("http://127.0.0.1:1")
            .unwrap()
            .build()
            .unwrap();
        let transport = HttpTransport::new(
            policy,
            IpAddressPolicy::loopback_for_tests(),
            fast_timeouts(),
        )
        .unwrap();

        let url = loopback_url(rejected_addr, "/private-token");
        let error = expect_error(transport.get(&url, HeaderMap::new(), 64).await);

        assert_eq!(error.kind(), DownloadErrorKind::Input);
        assert_eq!(error.reason_code(), "url_origin_not_allowed");
        assert!(!error.to_string().contains("127.0.0.1"));
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "transport attempted network I/O for a rejected URL"
        );
    }

    #[test]
    fn dns_resolution_rejects_more_than_the_address_limit() {
        let addresses = || {
            (0..=MAX_RESOLVED_ADDRESSES)
                .map(|index| SocketAddr::new("8.8.8.8".parse().unwrap(), index as u16))
        };

        let collected = expect_error(collect_resolved_addresses(addresses()));
        assert_eq!(collected.kind(), DownloadErrorKind::Network);
        assert_eq!(collected.reason_code(), "dns_too_many_addresses");

        let bounded = collect_resolved_addresses(addresses().take(MAX_RESOLVED_ADDRESSES))
            .expect("exactly the address limit must be accepted");
        assert_eq!(bounded.len(), MAX_RESOLVED_ADDRESSES);

        let validated = expect_error(validate_resolved_addresses(
            IpAddressPolicy::production(),
            addresses().collect(),
        ));
        assert_eq!(validated.kind(), DownloadErrorKind::Network);
        assert_eq!(validated.reason_code(), "dns_too_many_addresses");
    }

    #[test]
    fn dns_validation_helpers_reject_non_public_addresses() {
        fn socket(ip: &str) -> SocketAddr {
            SocketAddr::new(ip.parse().unwrap(), 0)
        }

        let production = IpAddressPolicy::production();
        let empty = expect_error(validate_resolved_addresses(production, Vec::new()));
        assert_eq!(empty.reason_code(), "dns_no_addresses");

        for ip in [
            "0.0.0.0",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "192.168.1.1",
            "::",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:8.8.8.8",
        ] {
            let error = expect_error(validate_resolved_addresses(production, vec![socket(ip)]));
            assert_eq!(error.kind(), DownloadErrorKind::Network, "{ip}");
            assert_eq!(error.reason_code(), "dns_address_disallowed", "{ip}");
            assert!(!error.to_string().contains(ip));
        }

        let mixed = vec![socket("8.8.8.8"), socket("127.0.0.1")];
        assert_eq!(
            expect_error(validate_resolved_addresses(production, mixed)).reason_code(),
            "dns_address_disallowed"
        );

        let public = vec![socket("8.8.8.8"), socket("2606:4700:4700::1111")];
        assert_eq!(
            validate_resolved_addresses(production, public.clone()).unwrap(),
            public
        );

        let loopback = IpAddressPolicy::loopback_for_tests();
        let local = vec![socket("127.0.0.1"), socket("::1")];
        assert_eq!(
            validate_resolved_addresses(loopback, local.clone()).unwrap(),
            local
        );
        assert!(validate_resolved_addresses(loopback, vec![socket("0.0.0.0")]).is_err());
        assert!(validate_resolved_addresses(loopback, vec![socket("10.0.0.1")]).is_err());
    }

    #[test]
    fn ip_literal_hosts_obey_the_ip_policy() {
        let loopback = Url::parse("http://127.0.0.1:8080/file").unwrap();
        assert!(validate_url_ip_literal(&loopback, IpAddressPolicy::loopback_for_tests()).is_ok());
        let error = validate_url_ip_literal(&loopback, IpAddressPolicy::production()).unwrap_err();
        assert_eq!(error.reason_code(), "dns_address_disallowed");
    }

    #[tokio::test]
    async fn custom_resolver_uses_the_configured_ip_policy() {
        let name: Name = "localhost".parse().unwrap();
        let addrs = match PolicyDnsResolver::new(IpAddressPolicy::loopback_for_tests())
            .resolve(name)
            .await
        {
            Ok(addrs) => addrs.collect::<Vec<_>>(),
            Err(_) => panic!("loopback policy should accept localhost"),
        };
        assert!(!addrs.is_empty());
        for address in &addrs {
            assert!(address.ip().is_loopback());
            assert_eq!(address.port(), 0);
        }

        let name: Name = "localhost".parse().unwrap();
        let error = match PolicyDnsResolver::new(IpAddressPolicy::production())
            .resolve(name)
            .await
        {
            Ok(_) => panic!("production policy must reject loopback resolution"),
            Err(error) => error,
        };
        let sanitized = error
            .downcast_ref::<DownloadError>()
            .expect("resolver error must be sanitized");
        assert_eq!(sanitized.kind(), DownloadErrorKind::Network);
        assert_eq!(sanitized.reason_code(), "dns_address_disallowed");
    }

    #[test]
    fn invalid_timeout_policy_is_rejected() {
        let policy = UrlPolicy::builder()
            .allow_loopback_for_tests("http://127.0.0.1:8080")
            .unwrap()
            .build()
            .unwrap();
        let timeouts = TimeoutPolicy {
            connect: Duration::ZERO,
            ..TimeoutPolicy::default()
        };
        let error =
            match HttpTransport::new(policy, IpAddressPolicy::loopback_for_tests(), timeouts) {
                Ok(_) => panic!("invalid timeout policy should fail"),
                Err(error) => error,
            };
        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "timeouts_connect_out_of_range");
    }
}
