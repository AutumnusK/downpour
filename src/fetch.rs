//! Retrying HTTP fetch orchestration.
//!
//! [`RetryingHttpClient`] wraps [`HttpTransport`] with attempt scheduling and
//! cooperative cancellation. The transport remains responsible for URL, DNS,
//! timeout, redirect, content-encoding, and body-limit policies.
#![allow(dead_code)]

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use reqwest::StatusCode;
use reqwest::header::{HeaderMap, RETRY_AFTER};
use tokio::time::sleep;
use url::Url;

use crate::cancel::{ControlToken, OPERATION_CANCELLED};
use crate::config::RetryPolicy;
use crate::error::{DownloadError, DownloadErrorKind};
use crate::parse::parse_retry_after;
use crate::retry::{RetryAfter, RetryDecision, RetrySchedule};
use crate::transport::{HttpTransport, TransportResponse};

const RETRYABLE_STATUS_EXHAUSTED_REASON: &str = "retryable_status_exhausted";

/// An HTTP client that retries transient transport and response failures.
///
/// The wrapper owns an [`HttpTransport`] and a validated [`RetryPolicy`]. Each
/// call to [`get`](Self::get) uses an independent retry schedule and preserves
/// the transport's streaming response behavior.
#[derive(Clone)]
pub struct RetryingHttpClient {
    transport: HttpTransport,
    retry_policy: RetryPolicy,
}

impl RetryingHttpClient {
    /// Creates a retrying client after validating `retry_policy`.
    ///
    /// # Errors
    ///
    /// Returns the stable validation error produced by
    /// [`RetryPolicy::validate`] when the policy is invalid.
    pub fn new(transport: HttpTransport, retry_policy: RetryPolicy) -> Result<Self, DownloadError> {
        retry_policy.validate()?;
        Ok(Self {
            transport,
            retry_policy,
        })
    }

    /// Returns the wrapped HTTP transport.
    #[must_use]
    pub fn transport(&self) -> &HttpTransport {
        &self.transport
    }

    /// Returns the validated retry policy used for each request.
    #[must_use]
    pub const fn retry_policy(&self) -> &RetryPolicy {
        &self.retry_policy
    }

    /// Sends a bounded GET request with cooperative retries.
    ///
    /// [`DownloadErrorKind::Timeout`] and [`DownloadErrorKind::Network`]
    /// transport errors are retried. HTTP `408`, `429`, and every `500..=599`
    /// response are also retried. Every other transport error and every other
    /// HTTP status is returned immediately; non-retryable HTTP statuses are
    /// returned as a normal [`TransportResponse`] so the caller can classify
    /// them. Request headers are cloned for each attempt and passed unchanged
    /// to [`HttpTransport::get`], which owns header normalization policy.
    ///
    /// A syntactically valid, unambiguous `Retry-After` response header on a
    /// retryable status overrides exponential backoff. Its delay is clamped to
    /// [`RetryPolicy::max_backoff`]. Invalid, non-ASCII, repeated, or otherwise
    /// ambiguous values are ignored and fall back to exponential backoff; the
    /// raw header value is never retained in an error or tracing field.
    ///
    /// Cancellation and pause are checked before every attempt. Cancellation
    /// also interrupts an in-flight attempt and any backoff sleep. Pause stops
    /// the next attempt until the token is resumed, while an in-flight attempt
    /// and a backoff sleep may finish first.
    ///
    /// # Errors
    ///
    /// If retries are exhausted while handling retryable HTTP statuses, this
    /// returns [`DownloadErrorKind::Network`] with reason code
    /// `retryable_status_exhausted`. If the final attempt fails with a
    /// retryable transport error, that sanitized transport error is returned
    /// unchanged, retaining its stable kind and reason code. A non-retryable
    /// transport error or cancellation is returned immediately.
    ///
    /// Error values and tracing fields never contain URLs, query strings,
    /// request or response header values, credentials, tokens, or upstream
    /// error text.
    pub async fn get(
        &self,
        url: &Url,
        headers: HeaderMap,
        max_body_bytes: u64,
        control: &ControlToken,
    ) -> Result<TransportResponse, DownloadError> {
        let transport = self.transport.clone();
        let request_url = url.clone();
        let request_headers = headers;

        run_retry_loop(
            self.retry_policy,
            control,
            SystemTime::now,
            move |_attempt_index| {
                let transport = transport.clone();
                let request_url = request_url.clone();
                let request_headers = request_headers.clone();
                async move {
                    send_once(&transport, &request_url, request_headers, max_body_bytes).await
                }
            },
            |delay| {
                let control = control.clone();
                async move { sleep_interruptibly(delay, &control).await }
            },
        )
        .await
    }

    /// Fetches a small response body under an explicit byte limit.
    ///
    /// This convenience method uses the same retry, `Retry-After`,
    /// cancellation, pause, header, and error semantics as [`get`](Self::get).
    /// A retryable response status or a retryable body-read error starts the
    /// next attempt. Any successful (`2xx`) response is buffered up to
    /// `max_body_bytes`; larger responses fail with
    /// [`DownloadErrorKind::Validation`] and reason code `body_limit_exceeded`.
    ///
    /// Non-retryable non-success statuses are converted to sanitized errors
    /// because this helper returns only body bytes. `401` and `403` map to
    /// [`DownloadErrorKind::Permission`] with `http_status_unauthorized` or
    /// `http_status_forbidden`; `404` and `410` map to
    /// [`DownloadErrorKind::NotFound`] with `http_status_not_found` or
    /// `http_status_gone`; other `4xx` statuses map to
    /// [`DownloadErrorKind::Input`] with `http_status_client_error`; and
    /// remaining statuses map to [`DownloadErrorKind::Unsupported`] with
    /// `http_status_unsupported`.
    ///
    /// # Errors
    ///
    /// Returns the same retry-exhaustion and cancellation errors as
    /// [`get`](Self::get), the sanitized status errors described above, or a
    /// transport or body-limit error.
    pub async fn get_body(
        &self,
        url: &Url,
        headers: HeaderMap,
        max_body_bytes: u64,
        control: &ControlToken,
    ) -> Result<Bytes, DownloadError> {
        let transport = self.transport.clone();
        let request_url = url.clone();
        let request_headers = headers;

        run_retry_loop(
            self.retry_policy,
            control,
            SystemTime::now,
            move |_attempt_index| {
                let transport = transport.clone();
                let request_url = request_url.clone();
                let request_headers = request_headers.clone();
                async move {
                    send_body_once(&transport, &request_url, request_headers, max_body_bytes).await
                }
            },
            |delay| {
                let control = control.clone();
                async move { sleep_interruptibly(delay, &control).await }
            },
        )
        .await
    }
}
/// One attempt's classified result for the retry loop.
enum AttemptOutcome<T> {
    /// The attempt produced a caller-visible value.
    Complete(T),
    /// The attempt failed in a way that may succeed on another attempt.
    Retry {
        /// Optional server-provided retry delay hint.
        retry_after: Option<RetryAfter>,
        /// Failure used if no attempts remain.
        failure: RetryFailure,
    },
    /// The attempt failed in a way that must not be retried.
    Fatal(DownloadError),
}

/// Retryable failure retained until attempt exhaustion is known.
enum RetryFailure {
    /// A retryable HTTP response status.
    Status(StatusCode),
    /// A retryable transport error in sanitized form.
    Transport(DownloadError),
}

impl RetryFailure {
    /// Produces the documented error after the retry schedule is exhausted.
    const fn into_exhausted_error(self) -> DownloadError {
        match self {
            Self::Status(_) => DownloadError::new(
                DownloadErrorKind::Network,
                RETRYABLE_STATUS_EXHAUSTED_REASON,
            ),
            Self::Transport(error) => error,
        }
    }
}

/// Polls `future` unless cancellation becomes ready first.
async fn await_or_cancel<T, F>(future: F, control: &ControlToken) -> Result<T, DownloadError>
where
    F: Future<Output = T>,
{
    let mut future = pin!(future);
    let mut cancelled = pin!(control.wait_until_cancelled());
    poll_fn(move |context| {
        if cancelled.as_mut().poll(context).is_ready() {
            return Poll::Ready(Err(operation_cancelled()));
        }
        future.as_mut().poll(context).map(Ok)
    })
    .await
}

/// Runs attempts with one validated schedule and cooperative control.
async fn run_retry_loop<T, Attempt, AttemptFuture, Sleep, SleepFuture, Now>(
    policy: RetryPolicy,
    control: &ControlToken,
    mut now: Now,
    mut attempt: Attempt,
    mut sleep_delay: Sleep,
) -> Result<T, DownloadError>
where
    Attempt: FnMut(u32) -> AttemptFuture,
    AttemptFuture: Future<Output = AttemptOutcome<T>>,
    Sleep: FnMut(Duration) -> SleepFuture,
    SleepFuture: Future<Output = Result<(), DownloadError>>,
    Now: FnMut() -> SystemTime,
{
    let mut schedule = RetrySchedule::new(policy)?;

    loop {
        control.wait_until_running().await?;
        let attempt_index = schedule.failed_attempts();
        let outcome = await_or_cancel(attempt(attempt_index), control).await?;

        match outcome {
            AttemptOutcome::Complete(value) => return Ok(value),
            AttemptOutcome::Fatal(error) => return Err(error),
            AttemptOutcome::Retry {
                retry_after,
                failure,
            } => match schedule.record_failure(retry_after, now()) {
                RetryDecision::Exhausted => {
                    trace_exhaustion(schedule.failed_attempts(), &failure);
                    return Err(failure.into_exhausted_error());
                }
                RetryDecision::Retry { delay } => {
                    trace_retry(schedule.failed_attempts(), &failure, delay);
                    if !delay.is_zero() {
                        sleep_delay(delay).await?;
                    }
                }
            },
        }
    }
}

/// Performs one transport attempt and classifies its outcome.
async fn send_once(
    transport: &HttpTransport,
    url: &Url,
    headers: HeaderMap,
    max_body_bytes: u64,
) -> AttemptOutcome<TransportResponse> {
    match transport.get(url, headers, max_body_bytes).await {
        Ok(response) if is_retryable_status(response.status()) => {
            let retry_after = retry_after_from_headers(response.headers());
            AttemptOutcome::Retry {
                retry_after,
                failure: RetryFailure::Status(response.status()),
            }
        }
        Ok(response) => AttemptOutcome::Complete(response),
        Err(error) if is_retryable_transport_error(error) => AttemptOutcome::Retry {
            retry_after: None,
            failure: RetryFailure::Transport(error),
        },
        Err(error) => AttemptOutcome::Fatal(error),
    }
}

/// Performs one bounded-body attempt and classifies body-read failures.
async fn send_body_once(
    transport: &HttpTransport,
    url: &Url,
    headers: HeaderMap,
    max_body_bytes: u64,
) -> AttemptOutcome<Bytes> {
    match send_once(transport, url, headers, max_body_bytes).await {
        AttemptOutcome::Complete(response) if response.status().is_success() => {
            match response.read_body_limited(max_body_bytes).await {
                Ok(body) => AttemptOutcome::Complete(body),
                Err(error) if is_retryable_transport_error(error) => AttemptOutcome::Retry {
                    retry_after: None,
                    failure: RetryFailure::Transport(error),
                },
                Err(error) => AttemptOutcome::Fatal(error),
            }
        }
        AttemptOutcome::Complete(response) => {
            AttemptOutcome::Fatal(status_error(response.status()))
        }
        AttemptOutcome::Retry {
            retry_after,
            failure,
        } => AttemptOutcome::Retry {
            retry_after,
            failure,
        },
        AttemptOutcome::Fatal(error) => AttemptOutcome::Fatal(error),
    }
}

/// Returns whether an HTTP status is eligible for retry.
fn is_retryable_status(status: StatusCode) -> bool {
    let code = status.as_u16();
    code == 408 || code == 429 || (500..=599).contains(&code)
}

/// Returns whether a sanitized transport error is eligible for retry.
const fn is_retryable_transport_error(error: DownloadError) -> bool {
    matches!(
        error.kind(),
        DownloadErrorKind::Timeout | DownloadErrorKind::Network
    )
}

/// Extracts one strict `Retry-After` hint from response headers.
///
/// Repeated headers, non-UTF-8 values, and invalid values yield `None` so the
/// scheduler falls back to exponential backoff without retaining the input.
fn retry_after_from_headers(headers: &HeaderMap) -> Option<RetryAfter> {
    let mut values = headers.get_all(RETRY_AFTER).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }

    let value = value.to_str().ok()?;
    parse_retry_after(value).ok().map(RetryAfter::from_parsed)
}

/// Maps a non-success status to a sanitized error for the body helper.
const fn status_error(status: StatusCode) -> DownloadError {
    match status.as_u16() {
        401 => DownloadError::new(DownloadErrorKind::Permission, "http_status_unauthorized"),
        403 => DownloadError::new(DownloadErrorKind::Permission, "http_status_forbidden"),
        404 => DownloadError::new(DownloadErrorKind::NotFound, "http_status_not_found"),
        410 => DownloadError::new(DownloadErrorKind::NotFound, "http_status_gone"),
        400..=499 => DownloadError::new(DownloadErrorKind::Input, "http_status_client_error"),
        _ => DownloadError::new(DownloadErrorKind::Unsupported, "http_status_unsupported"),
    }
}

/// Sleeps for `delay` unless cancellation arrives first.
async fn sleep_interruptibly(delay: Duration, control: &ControlToken) -> Result<(), DownloadError> {
    if delay.is_zero() {
        return if control.is_cancelled() {
            Err(operation_cancelled())
        } else {
            Ok(())
        };
    }

    await_or_cancel(sleep(delay), control).await?;
    Ok(())
}

/// Emits a sanitized retry event without request or response header values.
fn trace_retry(attempt: u32, failure: &RetryFailure, delay: Duration) {
    let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
    match failure {
        RetryFailure::Status(status) => tracing::debug!(
            component = "downpour",
            stage = "retry",
            attempt,
            status = status.as_u16(),
            delay_ms,
            "retrying after HTTP status"
        ),
        RetryFailure::Transport(error) => tracing::debug!(
            component = "downpour",
            stage = "retry",
            attempt,
            error_kind = error.kind().as_str(),
            reason_code = error.reason_code(),
            delay_ms,
            "retrying after transport error"
        ),
    }
}

/// Emits a sanitized exhaustion event.
fn trace_exhaustion(attempt: u32, failure: &RetryFailure) {
    match failure {
        RetryFailure::Status(status) => tracing::debug!(
            component = "downpour",
            stage = "retry",
            attempt,
            status = status.as_u16(),
            exhausted = true,
            "retry attempts exhausted"
        ),
        RetryFailure::Transport(error) => tracing::debug!(
            component = "downpour",
            stage = "retry",
            attempt,
            error_kind = error.kind().as_str(),
            reason_code = error.reason_code(),
            exhausted = true,
            "retry attempts exhausted"
        ),
    }
}

/// Creates the stable cancellation error used by this module.
const fn operation_cancelled() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Cancelled, OPERATION_CANCELLED)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::future::ready;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::UNIX_EPOCH;

    use reqwest::header::{ACCEPT_ENCODING, AUTHORIZATION, HeaderValue};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    use super::*;
    use crate::config::TimeoutPolicy;
    use crate::ip_policy::IpAddressPolicy;
    use crate::policy::UrlPolicy;

    const TEST_WAIT: Duration = Duration::from_secs(2);

    fn policy(max_attempts: u32, initial_ms: u64, max_ms: u64, jitter_percent: u8) -> RetryPolicy {
        RetryPolicy {
            max_attempts,
            initial_backoff: Duration::from_millis(initial_ms),
            max_backoff: Duration::from_millis(max_ms),
            jitter_percent,
        }
    }

    fn status_retry(status: u16, retry_after: Option<RetryAfter>) -> AttemptOutcome<u32> {
        AttemptOutcome::Retry {
            retry_after,
            failure: RetryFailure::Status(StatusCode::from_u16(status).unwrap()),
        }
    }

    fn transport_retry(kind: DownloadErrorKind, code: &'static str) -> AttemptOutcome<u32> {
        AttemptOutcome::Retry {
            retry_after: None,
            failure: RetryFailure::Transport(DownloadError::new(kind, code)),
        }
    }

    #[test]
    fn retry_status_classification_matches_contract() {
        for status in [408, 429, 500, 501, 502, 503, 504, 599] {
            assert!(is_retryable_status(StatusCode::from_u16(status).unwrap()));
        }

        for status in [200, 206, 301, 304, 400, 401, 403, 404, 409, 499] {
            assert!(!is_retryable_status(StatusCode::from_u16(status).unwrap()));
        }
    }

    #[test]
    fn transport_error_classification_matches_contract() {
        assert!(is_retryable_transport_error(DownloadError::new(
            DownloadErrorKind::Timeout,
            "http_response_headers_timeout"
        )));
        assert!(is_retryable_transport_error(DownloadError::new(
            DownloadErrorKind::Network,
            "http_connect_failed"
        )));

        for kind in [
            DownloadErrorKind::Input,
            DownloadErrorKind::Validation,
            DownloadErrorKind::Cancelled,
            DownloadErrorKind::Integrity,
            DownloadErrorKind::Permission,
            DownloadErrorKind::NotFound,
            DownloadErrorKind::Conflict,
            DownloadErrorKind::Storage,
            DownloadErrorKind::Unsupported,
            DownloadErrorKind::Internal,
        ] {
            assert!(!is_retryable_transport_error(DownloadError::new(
                kind, "test"
            )));
        }
    }

    #[test]
    fn retry_after_parser_accepts_seconds_zero_and_dates() {
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static("7"));
        assert_eq!(
            retry_after_from_headers(&headers),
            Some(RetryAfter::Delay(Duration::from_secs(7)))
        );

        headers.insert(RETRY_AFTER, HeaderValue::from_static("0"));
        assert_eq!(
            retry_after_from_headers(&headers),
            Some(RetryAfter::Delay(Duration::ZERO))
        );

        headers.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Thu, 01 Jan 1970 00:00:10 GMT"),
        );
        assert_eq!(
            retry_after_from_headers(&headers),
            Some(RetryAfter::Date(UNIX_EPOCH + Duration::from_secs(10)))
        );
    }

    #[test]
    fn malformed_and_ambiguous_retry_after_values_are_ignored() {
        let mut headers = HeaderMap::new();
        assert_eq!(retry_after_from_headers(&headers), None);

        for value in ["not-a-delay", "5, 10", "5 ", "", "18446744073709551616"] {
            headers.insert(RETRY_AFTER, HeaderValue::from_str(value).unwrap());
            assert_eq!(retry_after_from_headers(&headers), None, "{value}");
        }

        let mut repeated = HeaderMap::new();
        repeated.append(RETRY_AFTER, HeaderValue::from_static("5"));
        repeated.append(RETRY_AFTER, HeaderValue::from_static("10"));
        assert_eq!(retry_after_from_headers(&repeated), None);
    }

    #[tokio::test]
    async fn retryable_statuses_are_retried_with_exponential_backoff() {
        let control = ControlToken::new();
        let outcomes = VecDeque::from([
            status_retry(408, None),
            status_retry(429, None),
            status_retry(503, None),
            AttemptOutcome::Complete(42),
        ]);
        let attempts = Rc::new(RefCell::new(Vec::new()));
        let delays = Rc::new(RefCell::new(Vec::new()));
        let attempts_for_attempt = attempts.clone();
        let delays_for_sleep = delays.clone();
        let mut outcomes = outcomes;

        let result = run_retry_loop(
            policy(4, 10, 100, 0),
            &control,
            || UNIX_EPOCH,
            move |index| {
                attempts_for_attempt.borrow_mut().push(index);
                let outcome = outcomes.pop_front().unwrap();
                async move { outcome }
            },
            move |delay| {
                delays_for_sleep.borrow_mut().push(delay);
                ready(Ok::<(), DownloadError>(()))
            },
        )
        .await
        .unwrap();

        assert_eq!(result, 42);
        assert_eq!(*attempts.borrow(), vec![0, 1, 2, 3]);
        assert_eq!(
            *delays.borrow(),
            vec![
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_millis(40)
            ]
        );
    }

    #[tokio::test]
    async fn retry_after_seconds_dates_and_zero_control_retry_delay() {
        let control = ControlToken::new();
        let attempts = Rc::new(RefCell::new(Vec::new()));
        let delays = Rc::new(RefCell::new(Vec::new()));
        let attempts_for_attempt = attempts.clone();
        let delays_for_sleep = delays.clone();
        let mut outcomes = VecDeque::from([
            status_retry(429, Some(RetryAfter::Delay(Duration::from_secs(20)))),
            status_retry(
                503,
                Some(RetryAfter::Date(UNIX_EPOCH + Duration::from_secs(10))),
            ),
            status_retry(500, Some(RetryAfter::Delay(Duration::ZERO))),
            AttemptOutcome::Complete(7),
        ]);

        let result = run_retry_loop(
            policy(5, 1_000, 6_000, 0),
            &control,
            || UNIX_EPOCH + Duration::from_secs(3),
            move |index| {
                attempts_for_attempt.borrow_mut().push(index);
                let outcome = outcomes.pop_front().unwrap();
                async move { outcome }
            },
            move |delay| {
                delays_for_sleep.borrow_mut().push(delay);
                ready(Ok::<(), DownloadError>(()))
            },
        )
        .await
        .unwrap();

        assert_eq!(result, 7);
        assert_eq!(*attempts.borrow(), vec![0, 1, 2, 3]);
        assert_eq!(
            *delays.borrow(),
            vec![Duration::from_secs(6), Duration::from_secs(6)]
        );
    }

    #[tokio::test]
    async fn malformed_retry_after_falls_back_to_exponential_backoff() {
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static("private-value"));
        let ignored_hint = retry_after_from_headers(&headers);
        assert_eq!(ignored_hint, None);

        let control = ControlToken::new();
        let delays = Rc::new(RefCell::new(Vec::new()));
        let delays_for_sleep = delays.clone();
        let mut outcomes = VecDeque::from([
            status_retry(503, ignored_hint),
            status_retry(503, ignored_hint),
            AttemptOutcome::Complete(11),
        ]);

        let result = run_retry_loop(
            policy(3, 100, 1_000, 0),
            &control,
            || UNIX_EPOCH,
            move |_| {
                let outcome = outcomes.pop_front().unwrap();
                async move { outcome }
            },
            move |delay| {
                delays_for_sleep.borrow_mut().push(delay);
                ready(Ok::<(), DownloadError>(()))
            },
        )
        .await
        .unwrap();

        assert_eq!(result, 11);
        assert_eq!(
            *delays.borrow(),
            vec![Duration::from_millis(100), Duration::from_millis(200)]
        );
    }

    #[tokio::test]
    async fn retryable_transport_errors_are_retried_until_success() {
        let control = ControlToken::new();
        let attempts = Rc::new(RefCell::new(0_u32));
        let attempts_for_attempt = attempts.clone();
        let delays = Rc::new(RefCell::new(Vec::new()));
        let delays_for_sleep = delays.clone();
        let mut outcomes = VecDeque::from([
            transport_retry(DownloadErrorKind::Network, "http_connect_failed"),
            transport_retry(DownloadErrorKind::Timeout, "http_response_headers_timeout"),
            AttemptOutcome::Complete(9),
        ]);

        let result = run_retry_loop(
            policy(3, 25, 100, 0),
            &control,
            || UNIX_EPOCH,
            move |_| {
                *attempts_for_attempt.borrow_mut() += 1;
                let outcome = outcomes.pop_front().unwrap();
                async move { outcome }
            },
            move |delay| {
                delays_for_sleep.borrow_mut().push(delay);
                ready(Ok::<(), DownloadError>(()))
            },
        )
        .await
        .unwrap();

        assert_eq!(result, 9);
        assert_eq!(*attempts.borrow(), 3);
        assert_eq!(
            *delays.borrow(),
            vec![Duration::from_millis(25), Duration::from_millis(50)]
        );
    }

    #[tokio::test]
    async fn status_exhaustion_returns_stable_network_error() {
        let control = ControlToken::new();
        let attempts = Rc::new(RefCell::new(0_u32));
        let attempts_for_attempt = attempts.clone();
        let delays = Rc::new(RefCell::new(Vec::new()));
        let delays_for_sleep = delays.clone();
        let mut outcomes = VecDeque::<AttemptOutcome<u32>>::from([
            status_retry(408, None),
            status_retry(429, None),
            status_retry(503, None),
        ]);

        let error = run_retry_loop(
            policy(3, 1, 2, 0),
            &control,
            || UNIX_EPOCH,
            move |_| {
                *attempts_for_attempt.borrow_mut() += 1;
                let outcome = outcomes.pop_front().unwrap();
                async move { outcome }
            },
            move |delay| {
                delays_for_sleep.borrow_mut().push(delay);
                ready(Ok::<(), DownloadError>(()))
            },
        )
        .await
        .unwrap_err();

        assert_eq!(*attempts.borrow(), 3);
        assert_eq!(
            *delays.borrow(),
            vec![Duration::from_millis(1), Duration::from_millis(2)]
        );
        assert_eq!(error.kind(), DownloadErrorKind::Network);
        assert_eq!(error.reason_code(), "retryable_status_exhausted");
        assert_eq!(error.to_string(), "network: retryable_status_exhausted");
    }

    #[tokio::test]
    async fn transport_exhaustion_returns_final_sanitized_error() {
        let control = ControlToken::new();
        let mut outcomes = VecDeque::<AttemptOutcome<u32>>::from([
            transport_retry(DownloadErrorKind::Network, "http_connect_failed"),
            transport_retry(DownloadErrorKind::Timeout, "http_response_headers_timeout"),
        ]);

        let error = run_retry_loop(
            policy(2, 1, 1, 0),
            &control,
            || UNIX_EPOCH,
            move |_| {
                let outcome = outcomes.pop_front().unwrap();
                async move { outcome }
            },
            |_| ready(Ok::<(), DownloadError>(())),
        )
        .await
        .unwrap_err();

        assert_eq!(error.kind(), DownloadErrorKind::Timeout);
        assert_eq!(error.reason_code(), "http_response_headers_timeout");
        assert_eq!(error.to_string(), "timeout: http_response_headers_timeout");
    }

    #[tokio::test]
    async fn fatal_error_is_returned_without_retry_or_sleep() {
        let control = ControlToken::new();
        let attempts = Rc::new(RefCell::new(0_u32));
        let attempts_for_attempt = attempts.clone();
        let delays = Rc::new(RefCell::new(Vec::new()));
        let delays_for_sleep = delays.clone();
        let expected = DownloadError::new(DownloadErrorKind::Validation, "body_limit_exceeded");
        let mut outcomes = VecDeque::<AttemptOutcome<u32>>::from([AttemptOutcome::Fatal(expected)]);

        let error = run_retry_loop(
            policy(3, 1, 10, 0),
            &control,
            || UNIX_EPOCH,
            move |_| {
                *attempts_for_attempt.borrow_mut() += 1;
                let outcome = outcomes.pop_front().unwrap();
                async move { outcome }
            },
            move |delay| {
                delays_for_sleep.borrow_mut().push(delay);
                ready(Ok::<(), DownloadError>(()))
            },
        )
        .await
        .unwrap_err();

        assert_eq!(error, expected);
        assert_eq!(*attempts.borrow(), 1);
        assert!(delays.borrow().is_empty());
    }

    #[tokio::test]
    async fn cancellation_before_start_prevents_any_attempt() {
        let control = ControlToken::new();
        control.cancel();
        let attempts = Rc::new(RefCell::new(0_u32));
        let attempts_for_attempt = attempts.clone();

        let error = run_retry_loop(
            policy(3, 1, 10, 0),
            &control,
            || UNIX_EPOCH,
            move |_| {
                *attempts_for_attempt.borrow_mut() += 1;
                async { AttemptOutcome::Complete(1) }
            },
            |_| ready(Ok::<(), DownloadError>(())),
        )
        .await
        .unwrap_err();

        assert_eq!(*attempts.borrow(), 0);
        assert_eq!(error.kind(), DownloadErrorKind::Cancelled);
        assert_eq!(error.reason_code(), OPERATION_CANCELLED);
        assert_eq!(error.to_string(), "cancelled: operation_cancelled");
    }

    #[tokio::test]
    async fn cancellation_interrupts_backoff_without_waiting_for_full_delay() {
        let control = ControlToken::new();
        let task_control = control.clone();
        let sleep_control = control.clone();
        let sleep_started = Arc::new(Notify::new());
        let notified = sleep_started.clone();

        let handle = tokio::spawn(async move {
            let mut outcomes = VecDeque::<AttemptOutcome<u32>>::from([status_retry(503, None)]);
            run_retry_loop(
                policy(3, 10_000, 10_000, 0),
                &task_control,
                || UNIX_EPOCH,
                move |_| {
                    let outcome = outcomes.pop_front().unwrap();
                    async move { outcome }
                },
                move |delay| {
                    let control = sleep_control.clone();
                    let sleep_started = sleep_started.clone();
                    async move {
                        sleep_started.notify_one();
                        sleep_interruptibly(delay, &control).await
                    }
                },
            )
            .await
        });

        timeout(TEST_WAIT, notified.notified())
            .await
            .expect("backoff sleep did not start");
        control.cancel();

        let result = timeout(TEST_WAIT, handle)
            .await
            .expect("cancellation did not interrupt the backoff sleep")
            .expect("retry task panicked");
        let error = result.unwrap_err();
        assert_eq!(error.kind(), DownloadErrorKind::Cancelled);
        assert_eq!(error.reason_code(), OPERATION_CANCELLED);
    }

    #[tokio::test]
    async fn pause_blocks_next_attempt_until_resume() {
        let control = ControlToken::new();
        let task_control = control.clone();
        let pause_control = control.clone();
        let attempts = Arc::new(AtomicUsize::new(0));
        let task_attempts = attempts.clone();

        let handle = tokio::spawn(async move {
            let mut outcomes = VecDeque::from([
                transport_retry(DownloadErrorKind::Timeout, "http_request_timeout"),
                AttemptOutcome::Complete(5),
            ]);
            run_retry_loop(
                policy(2, 1, 1, 0),
                &task_control,
                || UNIX_EPOCH,
                move |index| {
                    task_attempts.fetch_add(1, Ordering::SeqCst);
                    if index == 0 {
                        pause_control.pause();
                    }
                    let outcome = outcomes.pop_front().unwrap();
                    async move { outcome }
                },
                |_| ready(Ok::<(), DownloadError>(())),
            )
            .await
        });

        timeout(TEST_WAIT, async {
            loop {
                if attempts.load(Ordering::SeqCst) == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("first attempt did not run");

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(!handle.is_finished());

        control.resume();
        let result = timeout(TEST_WAIT, handle)
            .await
            .expect("resume did not wake the retry task")
            .expect("retry task panicked")
            .unwrap();
        assert_eq!(result, 5);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn new_rejects_invalid_retry_policy() {
        let transport = test_transport(std::net::SocketAddr::from(([127, 0, 0, 1], 1)));
        let error = RetryingHttpClient::new(transport, policy(0, 1, 1, 0))
            .err()
            .expect("invalid policy must be rejected");
        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "retry_max_attempts_out_of_range");
    }

    enum TestResponse {
        Bytes(Vec<u8>),
        Close,
    }

    struct TestServer {
        addr: std::net::SocketAddr,
        requests: Arc<std::sync::Mutex<Vec<String>>>,
        task: std::sync::Mutex<Option<JoinHandle<()>>>,
    }

    impl TestServer {
        async fn spawn(responses: Vec<TestResponse>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
            let task_requests = requests.clone();
            let task = tokio::spawn(async move {
                for response in responses {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let head = read_request_head(&mut stream).await;
                    task_requests.lock().unwrap().push(head);
                    match response {
                        TestResponse::Bytes(bytes) => write_response(&mut stream, &bytes).await,
                        TestResponse::Close => drop(stream),
                    }
                }
            });

            Self {
                addr,
                requests,
                task: std::sync::Mutex::new(Some(task)),
            }
        }

        async fn finish(&self) {
            let task = self
                .task
                .lock()
                .unwrap()
                .take()
                .expect("server task already finished");
            timeout(TEST_WAIT, task)
                .await
                .expect("server task timed out")
                .expect("server task panicked");
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    fn fast_timeouts() -> TimeoutPolicy {
        TimeoutPolicy {
            connect: Duration::from_secs(1),
            response_headers: Duration::from_secs(2),
            read_idle: Duration::from_secs(2),
        }
    }

    fn test_transport(addr: std::net::SocketAddr) -> HttpTransport {
        let origin = format!("http://{addr}");
        let policy = UrlPolicy::builder()
            .allow_loopback_for_tests(&origin)
            .unwrap()
            .allow_query(true)
            .build()
            .unwrap();
        HttpTransport::new(
            policy,
            IpAddressPolicy::loopback_for_tests(),
            fast_timeouts(),
        )
        .unwrap()
    }

    fn test_client(addr: std::net::SocketAddr, retry_policy: RetryPolicy) -> RetryingHttpClient {
        RetryingHttpClient::new(test_transport(addr), retry_policy).unwrap()
    }

    fn loopback_url(addr: std::net::SocketAddr, path: &str) -> Url {
        Url::parse(&format!("http://{addr}{path}")).unwrap()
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

    fn response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut bytes = format!("HTTP/1.1 {status}\r\n");
        for (name, value) in headers {
            bytes.push_str(&format!("{name}: {value}\r\n"));
        }
        bytes.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        let mut bytes = bytes.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    #[tokio::test]
    async fn concrete_get_retries_503_and_preserves_caller_headers() {
        let server = TestServer::spawn(vec![
            TestResponse::Bytes(response(
                "503 Service Unavailable",
                &[("Retry-After", "0")],
                b"",
            )),
            TestResponse::Bytes(response("200 OK", &[], b"ready")),
        ])
        .await;
        let client = test_client(server.addr, policy(3, 10, 100, 0));
        let control = ControlToken::new();
        let mut headers = HeaderMap::new();
        headers.insert("x-request-purpose", HeaderValue::from_static("test"));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer placeholder"),
        );
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));

        let response = client
            .get(&loopback_url(server.addr, "/object"), headers, 64, &control)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(&response.read_body_limited(64).await.unwrap()[..], b"ready");

        server.finish().await;
        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        for request in requests {
            assert_eq!(request_header(&request, "x-request-purpose"), Some("test"));
            assert_eq!(
                request_header(&request, "authorization"),
                Some("Bearer placeholder")
            );
            assert_eq!(
                request_header(&request, "accept-encoding"),
                Some("identity")
            );
        }
    }

    #[tokio::test]
    async fn concrete_get_returns_non_retryable_4xx_without_retry() {
        let server = TestServer::spawn(vec![TestResponse::Bytes(response(
            "404 Not Found",
            &[],
            b"missing",
        ))])
        .await;
        let client = test_client(server.addr, policy(3, 1, 10, 0));
        let control = ControlToken::new();

        let response = client
            .get(
                &loopback_url(server.addr, "/missing"),
                HeaderMap::new(),
                64,
                &control,
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        server.finish().await;
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn concrete_get_retries_closed_connection_then_succeeds() {
        let server = TestServer::spawn(vec![
            TestResponse::Close,
            TestResponse::Bytes(response("200 OK", &[], b"recovered")),
        ])
        .await;
        let client = test_client(server.addr, policy(2, 1, 10, 0));
        let control = ControlToken::new();

        let response = client
            .get(
                &loopback_url(server.addr, "/flaky"),
                HeaderMap::new(),
                64,
                &control,
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            &response.read_body_limited(64).await.unwrap()[..],
            b"recovered"
        );
        server.finish().await;
        assert_eq!(server.requests().len(), 2);
    }

    #[tokio::test]
    async fn concrete_status_exhaustion_is_sanitized() {
        let server = TestServer::spawn(vec![
            TestResponse::Bytes(response(
                "503 Service Unavailable",
                &[("Retry-After", "private-value")],
                b"secret-body",
            )),
            TestResponse::Bytes(response(
                "503 Service Unavailable",
                &[("Retry-After", "private-value")],
                b"secret-body",
            )),
        ])
        .await;
        let client = test_client(server.addr, policy(2, 1, 1, 0));
        let control = ControlToken::new();

        let error = client
            .get(
                &loopback_url(server.addr, "/busy?token=private-value"),
                HeaderMap::new(),
                64,
                &control,
            )
            .await
            .err()
            .expect("retryable statuses must be exhausted");

        assert_eq!(error.kind(), DownloadErrorKind::Network);
        assert_eq!(error.reason_code(), "retryable_status_exhausted");
        assert_eq!(error.to_string(), "network: retryable_status_exhausted");
        assert!(!error.to_string().contains("127.0.0.1"));
        assert!(!error.to_string().contains("private-value"));
        server.finish().await;
        assert_eq!(server.requests().len(), 2);
    }

    #[tokio::test]
    async fn get_body_retries_then_returns_bounded_bytes() {
        let server = TestServer::spawn(vec![
            TestResponse::Bytes(response(
                "429 Too Many Requests",
                &[("Retry-After", "0")],
                b"",
            )),
            TestResponse::Bytes(response("200 OK", &[], b"small-body")),
        ])
        .await;
        let client = test_client(server.addr, policy(3, 1, 10, 0));
        let control = ControlToken::new();

        let body = client
            .get_body(
                &loopback_url(server.addr, "/small"),
                HeaderMap::new(),
                64,
                &control,
            )
            .await
            .unwrap();

        assert_eq!(&body[..], b"small-body");
        server.finish().await;
        assert_eq!(server.requests().len(), 2);
    }

    #[tokio::test]
    async fn get_body_enforces_its_explicit_limit_without_retry() {
        let server = TestServer::spawn(vec![TestResponse::Bytes(response(
            "200 OK",
            &[],
            b"12345678",
        ))])
        .await;
        let client = test_client(server.addr, policy(3, 1, 10, 0));
        let control = ControlToken::new();

        let error = client
            .get_body(
                &loopback_url(server.addr, "/too-large"),
                HeaderMap::new(),
                4,
                &control,
            )
            .await
            .unwrap_err();

        assert_eq!(error.kind(), DownloadErrorKind::Validation);
        assert_eq!(error.reason_code(), "body_limit_exceeded");
        server.finish().await;
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn get_body_maps_non_retryable_status_to_sanitized_error() {
        let server = TestServer::spawn(vec![TestResponse::Bytes(response(
            "403 Forbidden",
            &[],
            b"private-body",
        ))])
        .await;
        let client = test_client(server.addr, policy(3, 1, 10, 0));
        let control = ControlToken::new();

        let error = client
            .get_body(
                &loopback_url(server.addr, "/denied"),
                HeaderMap::new(),
                64,
                &control,
            )
            .await
            .unwrap_err();

        assert_eq!(error.kind(), DownloadErrorKind::Permission);
        assert_eq!(error.reason_code(), "http_status_forbidden");
        assert_eq!(error.to_string(), "permission: http_status_forbidden");
        server.finish().await;
        assert_eq!(server.requests().len(), 1);
    }
}
