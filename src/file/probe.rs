//! Resource probing and mirror compatibility checks.
//!
//! Probing sends one `Range: bytes=0-0` request per candidate source and
//! classifies only the response metadata. A `200 OK` body is never read or
//! buffered. URLs, response headers, and validator values are not logged.

use std::collections::HashMap;
use std::fmt;
use std::future::poll_fn;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;

use reqwest::StatusCode;
use reqwest::header::{HeaderMap, HeaderValue, RANGE};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use url::Url;

use crate::cancel::{ControlToken, OPERATION_CANCELLED};
use crate::error::{DownloadError, DownloadErrorKind};
use crate::fetch::RetryingHttpClient;
use crate::http_meta::{
    ProbeClassification, ResourceValidator, ResourceValidators, classify_probe_response,
};
use crate::progress::ProgressTracker;

const PROBE_RANGE: &str = "bytes=0-0";

/// A transfer mode selected from one probe response.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum ProbeMode {
    /// Byte ranges are supported and a usable strong validator is available.
    Range {
        /// Complete representation length.
        total_len: u64,
        /// Strong validator suitable for `If-Range`.
        validator: ResourceValidator,
    },
    /// The resource must be transferred as one response.
    SingleStream {
        /// Complete representation length, when declared.
        total_len: Option<u64>,
    },
    /// A zero-length resource that needs no body transfer.
    Empty,
}

impl fmt::Debug for ProbeMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Range { total_len, .. } => formatter
                .debug_struct("Range")
                .field("total_len", total_len)
                .field("validator", &"<redacted>")
                .finish(),
            Self::SingleStream { total_len } => formatter
                .debug_struct("SingleStream")
                .field("total_len", total_len)
                .finish(),
            Self::Empty => formatter.write_str("Empty"),
        }
    }
}

/// One classified probe response.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ProbeObservation {
    /// Selected transfer mode.
    pub(crate) mode: ProbeMode,
    /// Complete validator set returned by the source.
    pub(crate) validators: ResourceValidators,
}

impl fmt::Debug for ProbeObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProbeObservation")
            .field("mode", &self.mode)
            .field("validators", &"<redacted>")
            .finish()
    }
}

/// A resource successfully probed from one or more mirrors.
pub(crate) struct ResourceProbe {
    /// Canonical transfer mode shared by all compatible mirrors.
    pub(crate) mode: ProbeMode,
    /// Canonical validator set used to validate single-stream responses.
    pub(crate) validators: ResourceValidators,
    /// Original source indices whose probes matched the canonical metadata.
    pub(crate) source_indices: Vec<usize>,
}

/// Shared connection gate enforcing engine-wide and per-origin limits.
pub(crate) struct RequestLimiter {
    global: Arc<Semaphore>,
    max_per_origin: usize,
    origins: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl RequestLimiter {
    /// Creates a limiter with validated positive limits.
    pub(crate) fn new(max_total: usize, max_per_origin: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max_total)),
            max_per_origin,
            origins: Mutex::new(HashMap::new()),
        }
    }

    /// Acquires per-download, engine-wide, and per-origin request permits.
    pub(crate) async fn acquire(
        &self,
        per_download: &Arc<Semaphore>,
        url: &Url,
        control: &ControlToken,
    ) -> Result<RequestPermit, DownloadError> {
        let download = acquire_owned_or_cancel(Arc::clone(per_download), control).await?;
        let global = acquire_owned_or_cancel(Arc::clone(&self.global), control).await?;
        let origin = acquire_owned_or_cancel(self.origin_semaphore(url)?, control).await?;
        Ok(RequestPermit {
            _download: download,
            _global: global,
            _origin: origin,
        })
    }

    fn origin_semaphore(&self, url: &Url) -> Result<Arc<Semaphore>, DownloadError> {
        let key = origin_key(url);
        let mut origins = self
            .origins
            .lock()
            .map_err(|_| internal_error("origin_limiter_poisoned"))?;
        if let Some(semaphore) = origins.get(&key) {
            return Ok(Arc::clone(semaphore));
        }
        let semaphore = Arc::new(Semaphore::new(self.max_per_origin));
        origins.insert(key, Arc::clone(&semaphore));
        Ok(semaphore)
    }
}

/// Held permits for one in-flight HTTP request.
pub(crate) struct RequestPermit {
    _download: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
    _origin: OwnedSemaphorePermit,
}

/// Probes candidate sources and returns every compatible mirror.
///
/// Sources are probed sequentially. A source that fails probing is skipped as
/// long as another source succeeds. Once a canonical resource is established,
/// a reachable mirror with a different mode, total length, or validator causes
/// a sanitized conflict error instead of being silently ignored.
pub(crate) async fn probe_resource(
    client: &RetryingHttpClient,
    limiter: &RequestLimiter,
    per_download: &Arc<Semaphore>,
    urls: &[Url],
    control: &ControlToken,
    progress: &ProgressTracker,
) -> Result<ResourceProbe, DownloadError> {
    if urls.is_empty() {
        return Err(input_error("no_sources"));
    }

    let mut canonical: Option<(ProbeObservation, Vec<usize>)> = None;
    let mut last_error = None;

    for (index, url) in urls.iter().enumerate() {
        match probe_one(client, limiter, per_download, url, control, progress).await {
            Ok(observation) => {
                if let Some((canonical, sources)) = &mut canonical {
                    ensure_compatible(canonical, &observation)?;
                    sources.push(index);
                } else {
                    canonical = Some((observation, vec![index]));
                }
            }
            Err(error) if error.kind() == DownloadErrorKind::Cancelled => return Err(error),
            Err(error) => last_error = Some(error),
        }
    }

    let Some((canonical, source_indices)) = canonical else {
        return Err(last_error.unwrap_or_else(|| input_error("no_sources")));
    };

    Ok(ResourceProbe {
        mode: canonical.mode,
        validators: canonical.validators,
        source_indices,
    })
}

/// Classifies one probe response without touching its body.
pub(crate) fn classify_probe_headers(
    status: StatusCode,
    headers: &HeaderMap,
) -> Result<ProbeObservation, DownloadError> {
    let classification = match classify_probe_response(status, headers) {
        Ok(classification) => classification,
        Err(error)
            if error.kind() == DownloadErrorKind::Validation
                && error.reason_code() == "unknown_range_total" =>
        {
            let validators = ResourceValidators::from_headers(headers)?;
            return Ok(ProbeObservation {
                mode: ProbeMode::SingleStream { total_len: None },
                validators,
            });
        }
        Err(error) => return Err(error),
    };
    match classification {
        ProbeClassification::SingleStream {
            total_len: Some(0),
            validators,
        } => Ok(ProbeObservation {
            mode: ProbeMode::Empty,
            validators,
        }),
        ProbeClassification::SingleStream {
            total_len,
            validators,
        } => Ok(ProbeObservation {
            mode: ProbeMode::SingleStream { total_len },
            validators,
        }),
        ProbeClassification::Range {
            total_len,
            range,
            validators,
        } => {
            if range.offset() != 0 || range.length() != 1 {
                return Err(integrity_error("probe_range_mismatch"));
            }
            let mode = match validators.selected_validator() {
                Some(validator) => ProbeMode::Range {
                    total_len,
                    validator,
                },
                None => ProbeMode::SingleStream {
                    total_len: Some(total_len),
                },
            };
            Ok(ProbeObservation { mode, validators })
        }
        ProbeClassification::Unsatisfied {
            total_len: 0,
            validators,
        } => Ok(ProbeObservation {
            mode: ProbeMode::Empty,
            validators,
        }),
        ProbeClassification::Unsatisfied { .. } => {
            Err(conflict_error("unexpected_unsatisfied_probe"))
        }
    }
}

async fn probe_one(
    client: &RetryingHttpClient,
    limiter: &RequestLimiter,
    per_download: &Arc<Semaphore>,
    url: &Url,
    control: &ControlToken,
    progress: &ProgressTracker,
) -> Result<ProbeObservation, DownloadError> {
    let _slots = limiter.acquire(per_download, url, control).await?;
    control.wait_until_running().await?;
    let _activity = ProbeActivity::start(progress);

    let mut headers = HeaderMap::new();
    headers.insert(RANGE, HeaderValue::from_static(PROBE_RANGE));
    let response = client.get(url, headers, u64::MAX, control).await?;
    let observation = classify_probe_headers(response.status(), response.headers())?;
    drop(response);
    Ok(observation)
}

fn ensure_compatible(
    canonical: &ProbeObservation,
    candidate: &ProbeObservation,
) -> Result<(), DownloadError> {
    match (&canonical.mode, &candidate.mode) {
        (
            ProbeMode::Range {
                total_len: left_total,
                validator: left_validator,
            },
            ProbeMode::Range {
                total_len: right_total,
                validator: right_validator,
            },
        ) => {
            if left_total != right_total {
                return Err(conflict_error("mirror_total_mismatch"));
            }
            if left_validator != right_validator {
                return Err(conflict_error("mirror_validator_mismatch"));
            }
            Ok(())
        }
        (
            ProbeMode::SingleStream {
                total_len: left_total,
            },
            ProbeMode::SingleStream {
                total_len: right_total,
            },
        ) => {
            if left_total != right_total {
                return Err(conflict_error("mirror_total_mismatch"));
            }
            if canonical.validators != candidate.validators {
                return Err(conflict_error("mirror_validator_mismatch"));
            }
            Ok(())
        }
        (ProbeMode::Empty, ProbeMode::Empty) => {
            if canonical.validators != candidate.validators {
                return Err(conflict_error("mirror_validator_mismatch"));
            }
            Ok(())
        }
        _ => Err(conflict_error("mirror_mode_mismatch")),
    }
}

fn origin_key(url: &Url) -> String {
    let port = url.port_or_known_default().unwrap_or(0);
    format!(
        "{}://{}:{port}",
        url.scheme(),
        url.host_str().unwrap_or_default()
    )
}

async fn acquire_owned_or_cancel(
    semaphore: Arc<Semaphore>,
    control: &ControlToken,
) -> Result<OwnedSemaphorePermit, DownloadError> {
    let acquire = semaphore.acquire_owned();
    let mut acquire = pin!(acquire);
    let mut cancelled = pin!(control.wait_until_cancelled());
    poll_fn(|context| {
        if cancelled.as_mut().poll(context).is_ready() {
            return Poll::Ready(Err(operation_cancelled()));
        }
        match acquire.as_mut().poll(context) {
            Poll::Ready(Ok(permit)) => Poll::Ready(Ok(permit)),
            Poll::Ready(Err(_)) => Poll::Ready(Err(internal_error("connection_limiter_closed"))),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

struct ProbeActivity {
    progress: ProgressTracker,
}

impl ProbeActivity {
    fn start(progress: &ProgressTracker) -> Self {
        progress.increment_active_connections();
        Self {
            progress: progress.clone(),
        }
    }
}

impl Drop for ProbeActivity {
    fn drop(&mut self) {
        self.progress.decrement_active_connections();
    }
}

const fn operation_cancelled() -> DownloadError {
    DownloadError::new(DownloadErrorKind::Cancelled, OPERATION_CANCELLED)
}

const fn input_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Input, reason_code)
}

const fn integrity_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Integrity, reason_code)
}

const fn conflict_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Conflict, reason_code)
}

const fn internal_error(reason_code: &'static str) -> DownloadError {
    DownloadError::new(DownloadErrorKind::Internal, reason_code)
}

#[cfg(test)]
mod tests {
    use reqwest::header::{
        ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, ETAG, HeaderMap,
        HeaderValue, LAST_MODIFIED,
    };

    use super::*;

    const VALID_DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";

    fn headers(entries: &[(reqwest::header::HeaderName, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in entries {
            map.append(name.clone(), HeaderValue::from_str(value).unwrap());
        }
        map
    }

    fn range_headers(_total: u64, range: &str, etag: Option<&str>) -> HeaderMap {
        let mut entries = vec![
            (CONTENT_RANGE, range),
            (CONTENT_LENGTH, "1"),
            (ACCEPT_RANGES, "bytes"),
        ];
        if let Some(etag) = etag {
            entries.push((ETAG, etag));
        }
        headers(&entries)
    }

    #[test]
    fn classifies_200_single_stream_with_known_and_unknown_lengths() {
        let known = classify_probe_headers(
            StatusCode::OK,
            &headers(&[(CONTENT_LENGTH, "4096"), (ETAG, "\"v1\"")]),
        )
        .unwrap();
        assert!(matches!(
            known.mode,
            ProbeMode::SingleStream {
                total_len: Some(4096)
            }
        ));
        assert_eq!(
            known
                .validators
                .selected_validator()
                .unwrap()
                .to_header_value()
                .as_bytes(),
            b"\"v1\""
        );

        let unknown =
            classify_probe_headers(StatusCode::OK, &headers(&[(ETAG, "\"v1\"")])).unwrap();
        assert!(matches!(
            unknown.mode,
            ProbeMode::SingleStream { total_len: None }
        ));
    }

    #[test]
    fn classifies_206_as_range_only_with_exact_probe_and_usable_validator() {
        let strong = classify_probe_headers(
            StatusCode::PARTIAL_CONTENT,
            &range_headers(100, "bytes 0-0/100", Some("\"v1\"")),
        )
        .unwrap();
        assert!(matches!(
            strong.mode,
            ProbeMode::Range { total_len: 100, .. }
        ));

        let weak_only = classify_probe_headers(
            StatusCode::PARTIAL_CONTENT,
            &range_headers(100, "bytes 0-0/100", Some("W/\"v1\"")),
        )
        .unwrap();
        assert!(matches!(
            weak_only.mode,
            ProbeMode::SingleStream {
                total_len: Some(100)
            }
        ));

        let weak_with_date = classify_probe_headers(
            StatusCode::PARTIAL_CONTENT,
            &headers(&[
                (CONTENT_RANGE, "bytes 0-0/100"),
                (CONTENT_LENGTH, "1"),
                (ETAG, "W/\"v1\""),
                (LAST_MODIFIED, VALID_DATE),
            ]),
        )
        .unwrap();
        assert!(matches!(
            weak_with_date.mode,
            ProbeMode::Range { total_len: 100, .. }
        ));

        let other_range = classify_probe_headers(
            StatusCode::PARTIAL_CONTENT,
            &headers(&[
                (CONTENT_RANGE, "bytes 1-1/100"),
                (CONTENT_LENGTH, "1"),
                (ETAG, "\"v1\""),
            ]),
        )
        .unwrap_err();
        assert_eq!(other_range.kind(), DownloadErrorKind::Integrity);
        assert_eq!(other_range.reason_code(), "probe_range_mismatch");

        let unknown_total = classify_probe_headers(
            StatusCode::PARTIAL_CONTENT,
            &headers(&[
                (CONTENT_RANGE, "bytes 0-0/*"),
                (CONTENT_LENGTH, "1"),
                (ETAG, "\"v1\""),
            ]),
        )
        .unwrap();
        assert!(matches!(
            unknown_total.mode,
            ProbeMode::SingleStream { total_len: None }
        ));

        let length_mismatch = classify_probe_headers(
            StatusCode::PARTIAL_CONTENT,
            &headers(&[
                (CONTENT_RANGE, "bytes 0-0/100"),
                (CONTENT_LENGTH, "2"),
                (ETAG, "\"v1\""),
            ]),
        )
        .unwrap_err();
        assert_eq!(length_mismatch.kind(), DownloadErrorKind::Integrity);
        assert_eq!(length_mismatch.reason_code(), "content_length_mismatch");
    }

    #[test]
    fn classifies_zero_length_200_and_416_but_rejects_nonzero_416() {
        let empty_200 =
            classify_probe_headers(StatusCode::OK, &headers(&[(CONTENT_LENGTH, "0")])).unwrap();
        assert!(matches!(empty_200.mode, ProbeMode::Empty));

        let empty_416 = classify_probe_headers(
            StatusCode::RANGE_NOT_SATISFIABLE,
            &headers(&[(CONTENT_RANGE, "bytes */0"), (CONTENT_LENGTH, "0")]),
        )
        .unwrap();
        assert!(matches!(empty_416.mode, ProbeMode::Empty));

        let nonempty_416 = classify_probe_headers(
            StatusCode::RANGE_NOT_SATISFIABLE,
            &headers(&[(CONTENT_RANGE, "bytes */10"), (CONTENT_LENGTH, "0")]),
        )
        .unwrap_err();
        assert_eq!(nonempty_416.kind(), DownloadErrorKind::Conflict);
        assert_eq!(nonempty_416.reason_code(), "unexpected_unsatisfied_probe");
    }

    #[test]
    fn rejects_unexpected_status_and_non_identity_encoding() {
        let status =
            classify_probe_headers(StatusCode::NOT_FOUND, &headers(&[(CONTENT_LENGTH, "0")]))
                .unwrap_err();
        assert_eq!(status.kind(), DownloadErrorKind::Conflict);
        assert_eq!(status.reason_code(), "unexpected_probe_status");

        let encoded = classify_probe_headers(
            StatusCode::OK,
            &headers(&[(CONTENT_ENCODING, "gzip"), (CONTENT_LENGTH, "10")]),
        )
        .unwrap_err();
        assert_eq!(encoded.kind(), DownloadErrorKind::Validation);
        assert_eq!(encoded.reason_code(), "unsupported_content_encoding");
    }

    #[test]
    fn mirror_compatibility_requires_matching_mode_total_and_validator() {
        let base = ProbeObservation {
            mode: ProbeMode::Range {
                total_len: 100,
                validator: ResourceValidator::StrongEtag(
                    crate::http_meta::ETag::strong(b"v1").unwrap(),
                ),
            },
            validators: ResourceValidators::from_headers(&headers(&[(ETAG, "\"v1\"")])).unwrap(),
        };
        let same = ProbeObservation {
            mode: base.mode.clone(),
            validators: base.validators.clone(),
        };
        assert!(ensure_compatible(&base, &same).is_ok());

        let total_mismatch = ProbeObservation {
            mode: ProbeMode::Range {
                total_len: 101,
                validator: ResourceValidator::StrongEtag(
                    crate::http_meta::ETag::strong(b"v1").unwrap(),
                ),
            },
            validators: base.validators.clone(),
        };
        assert_eq!(
            ensure_compatible(&base, &total_mismatch)
                .unwrap_err()
                .reason_code(),
            "mirror_total_mismatch"
        );

        let validator_mismatch = ProbeObservation {
            mode: ProbeMode::Range {
                total_len: 100,
                validator: ResourceValidator::StrongEtag(
                    crate::http_meta::ETag::strong(b"v2").unwrap(),
                ),
            },
            validators: ResourceValidators::from_headers(&headers(&[(ETAG, "\"v2\"")])).unwrap(),
        };
        assert_eq!(
            ensure_compatible(&base, &validator_mismatch)
                .unwrap_err()
                .reason_code(),
            "mirror_validator_mismatch"
        );

        let mode_mismatch = ProbeObservation {
            mode: ProbeMode::SingleStream {
                total_len: Some(100),
            },
            validators: base.validators.clone(),
        };
        assert_eq!(
            ensure_compatible(&base, &mode_mismatch)
                .unwrap_err()
                .reason_code(),
            "mirror_mode_mismatch"
        );
    }
}
