//! Distributed HTTP transport policy.
//!
//! Control-plane replies have bounded memory and strict request deadlines.
//! Build artifacts travel through the native content store.
use crate::errors::{Context, Result};
#[cfg(any(feature = "dist-server", test))]
use std::time::Duration;

/// Server-side phases of a peer-content header response. Durations use
/// nanoseconds measured by the serving process, never synchronized clocks.
#[derive(Clone, Copy, Default)]
pub struct PeerServiceTiming {
    pub body: u64,
    pub queue: u64,
    pub handler: u64,
}

impl PeerServiceTiming {
    const HEADER: &str = "x-sccache-peer-service-ns";

    #[cfg(feature = "dist-server")]
    pub(crate) fn write(self, headers: &mut http::HeaderMap) {
        if let Ok(value) =
            http::HeaderValue::from_str(&format!("{},{},{}", self.body, self.queue, self.handler))
        {
            headers.insert(Self::HEADER, value);
        }
    }

    pub(crate) fn read(headers: &http::HeaderMap) -> Option<Self> {
        let mut values = headers.get(Self::HEADER)?.to_str().ok()?.split(',');
        let timing = Self {
            body: values.next()?.parse().ok()?,
            queue: values.next()?.parse().ok()?,
            handler: values.next()?.parse().ok()?,
        };
        values.next().is_none().then_some(timing)
    }

    pub(crate) const fn add(&mut self, other: Self) {
        self.body = self.body.saturating_add(other.body);
        self.queue = self.queue.saturating_add(other.queue);
        self.handler = self.handler.saturating_add(other.handler);
    }
}

/// Maximum encoded control-plane response size.
pub const CONTROL_RESPONSE_LIMIT: usize = 16 * 1024 * 1024;
const ERROR_RESPONSE_LIMIT: usize = 64 * 1024;
const fn response_limit(success: bool) -> usize {
    if success {
        CONTROL_RESPONSE_LIMIT
    } else {
        ERROR_RESPONSE_LIMIT
    }
}

/// Decode exactly one complete control-plane reply or request.
pub(super) fn decode_metadata<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> sccache_binary_codec::Result<T> {
    sccache_binary_codec::decode(bytes, bytes.len() as u64)
}

/// Preserve the distinction between an exhausted request, an interrupted
/// body stream and a policy size rejection through metadata dispatch.
#[cfg(feature = "dist-server")]
#[derive(Debug)]
pub(super) enum BoundedReadError {
    AlreadyExtracted,
    Io(std::io::Error),
    TooLarge,
}

#[cfg(feature = "dist-server")]
impl BoundedReadError {
    pub(super) fn status(&self) -> http::StatusCode {
        match self {
            Self::TooLarge => http::StatusCode::PAYLOAD_TOO_LARGE,
            Self::Io(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                http::StatusCode::REQUEST_TIMEOUT
            }
            Self::AlreadyExtracted | Self::Io(_) => http::StatusCode::BAD_REQUEST,
        }
    }
}

#[cfg(feature = "dist-server")]
impl std::fmt::Display for BoundedReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyExtracted => f.write_str("request body already extracted"),
            Self::Io(error) => write!(f, "request body read failed: {error}"),
            Self::TooLarge => f.write_str("request body exceeds size limit"),
        }
    }
}

#[cfg(feature = "dist-server")]
impl std::error::Error for BoundedReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::AlreadyExtracted | Self::TooLarge => None,
        }
    }
}

#[cfg(feature = "dist-client")]
pub async fn send_async<T: serde::de::DeserializeOwned>(req: wreq::RequestBuilder) -> Result<T> {
    send(req.timeout(sccache_timing::timeouts().legacy_control())).await
}

#[cfg(feature = "dist-server")]
pub(super) async fn send_control<T: serde::de::DeserializeOwned>(
    req: wreq::RequestBuilder,
) -> Result<T> {
    send(req).await
}

#[cfg(feature = "dist-server")]
pub(super) fn control_transport_failed(error: &anyhow::Error) -> bool {
    use crate::dist::native::failure::NativeFailure;
    NativeFailure::classify(error) == NativeFailure::Interrupted
        && error
            .downcast_ref::<wreq::Error>()
            .is_some_and(|error| error.status().is_none())
}

#[cfg(feature = "dist-server")]
fn control_retryable(error: &anyhow::Error) -> bool {
    use crate::dist::native::failure::NativeFailure;
    match NativeFailure::classify(error) {
        NativeFailure::Terminal => error.is::<tokio::time::error::Elapsed>(),
        failure => failure.replayable_control(),
    }
}

/// Replay only an idempotent control request, with a single overall deadline.
/// Split the budget so a stalled route cannot consume every attempt.
#[cfg(feature = "dist-server")]
pub(super) async fn replay_control<T, F, Fut>(timeout: Duration, mut attempt: F) -> Result<T>
where
    F: FnMut(Duration) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let started = tokio::time::Instant::now();
    let mut delay = Duration::from_millis(25);
    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(crate::build_runtime::NativeServiceBusy.into());
        }
        let attempt_timeout = remaining.min((timeout / 2).max(Duration::from_nanos(1)));
        let result = match tokio::time::timeout(attempt_timeout, attempt(attempt_timeout)).await {
            Ok(result) => result,
            Err(error) => Err(error.into()),
        };
        match result {
            Err(error) if control_retryable(&error) => {
                let remaining = timeout.saturating_sub(started.elapsed());
                if remaining <= delay {
                    return Err(error).context(crate::build_runtime::NativeServiceBusy);
                }
                log::debug!(
                    "replaying native control request after uncertain or busy response: {error:#}"
                );
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_millis(250));
            }
            result => return result,
        }
    }
}

async fn send<T: serde::de::DeserializeOwned>(req: wreq::RequestBuilder) -> Result<T> {
    use crate::dist::native::failure::ControlHttpFailure;
    let res = req.send().await?;
    let status = res.status();
    let bytes =
        crate::http_client::read_bounded_bytes_async(res, response_limit(status.is_success()))
            .await?;
    if !status.is_success() {
        let message = format!(
            "Error {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&bytes)
        );
        if status.is_client_error() {
            return Err(
                anyhow::Error::new(crate::errors::HttpClientError(message)).context(
                    ControlHttpFailure {
                        status,
                        message: format!("HTTP {status}"),
                    },
                ),
            );
        }
        return Err(ControlHttpFailure { status, message }.into());
    }
    decode_metadata(&bytes).context("failed to decode distributed HTTP response")
}

#[cfg(test)]
mod tests {
    #[test]
    fn peer_service_timing_rejects_incomplete_or_malformed_headers() -> Result<()> {
        let mut headers = http::HeaderMap::new();
        assert!(PeerServiceTiming::read(&headers).is_none());
        for malformed in ["", "1,2", "1,2,3,4", "1,-2,3", "1,2,18446744073709551616"] {
            headers.insert(
                PeerServiceTiming::HEADER,
                http::HeaderValue::from_str(malformed)?,
            );
            assert!(PeerServiceTiming::read(&headers).is_none());
        }
        headers.insert(
            PeerServiceTiming::HEADER,
            http::HeaderValue::from_static("10,20,30"),
        );
        let mut timing = PeerServiceTiming::read(&headers).context("missing service timing")?;
        timing.add(PeerServiceTiming {
            body: 7,
            queue: 8,
            handler: 9,
        });
        assert_eq!((timing.body, timing.queue, timing.handler), (17, 28, 39));
        #[cfg(feature = "dist-server")]
        {
            timing.write(&mut headers);
            assert_eq!(
                headers
                    .get(PeerServiceTiming::HEADER)
                    .context("missing timing header")?,
                "17,28,39"
            );
        }
        Ok(())
    }

    use super::*;

    #[cfg(any(feature = "dist-client", feature = "dist-server"))]
    fn mock_response(
        status: u16,
        body: Vec<u8>,
        reported_length: Option<usize>,
    ) -> (url::Url, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("test listener");
        let url = format!(
            "http://{}/test",
            listener.local_addr().expect("local address")
        )
        .parse()
        .expect("URL");
        let handler = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept test request");
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set read timeout");
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .expect("set write timeout");
            let mut request = [0; 1024];
            let _ = socket.read(&mut request);
            let reason = if status == 200 { "OK" } else { "Error" };
            let length = reported_length.unwrap_or(body.len());
            let header = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
            );
            if socket.write_all(header.as_bytes()).is_ok() {
                let _ = socket.write_all(&body);
            }
        });
        (url, handler)
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn assignment_recovers_truncated_acknowledgement() -> Result<()> {
        // The worker has accepted the request, but its response is truncated.
        // Another route can replay the same immutable assignment and recover
        // the acknowledgement without allocating another job.
        let (lost, lost_handler) = mock_response(200, Vec::new(), Some(1));
        let (recovered, recovered_handler) = mock_response(200, vec![7], None);
        let client = wreq::Client::builder().build()?;
        let body = bytes::Bytes::from_static(b"same job and declaration");
        let routes = [lost, recovered];
        let mut attempts = 0;
        let result: u8 = replay_control(Duration::from_secs(5), |timeout| {
            let url = &routes[attempts.min(routes.len() - 1)];
            attempts += 1;
            send_control(
                client
                    .post(url.as_str())
                    .timeout(timeout)
                    .body(body.clone()),
            )
        })
        .await?;
        assert_eq!(result, 7);
        assert_eq!(attempts, 2);
        lost_handler.join().expect("lost response server");
        recovered_handler.join().expect("recovery response server");
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn assignment_retries_busy_but_not_conflicting_declarations() -> Result<()> {
        let (busy, busy_handler) = mock_response(503, b"busy".to_vec(), None);
        let (conflict, conflict_handler) = mock_response(400, b"conflict".to_vec(), None);
        let client = wreq::Client::builder().build()?;
        let routes = [busy, conflict];
        let mut attempts = 0;
        let result = replay_control::<u8, _, _>(Duration::from_secs(5), |timeout| {
            let url = &routes[attempts.min(routes.len() - 1)];
            attempts += 1;
            send_control(client.post(url.as_str()).timeout(timeout))
        })
        .await;
        assert!(matches!(result, Err(error) if error.is::<crate::errors::HttpClientError>()));
        assert_eq!(attempts, 2);
        busy_handler.join().expect("busy response server");
        conflict_handler
            .join()
            .expect("conflicting response server");
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn assignment_replays_temporary_http_statuses_and_stops_on_unsupported_protocol()
    -> Result<()> {
        let responses = [
            mock_response(429, b"rate limited".to_vec(), None),
            mock_response(502, b"gateway".to_vec(), None),
            mock_response(504, b"gateway timeout".to_vec(), None),
            mock_response(501, b"unsupported".to_vec(), None),
        ];
        let client = wreq::Client::builder().no_proxy().build()?;
        let mut attempts = 0;
        let result = replay_control::<u8, _, _>(Duration::from_secs(5), |timeout| {
            let url = &responses[attempts.min(responses.len() - 1)].0;
            attempts += 1;
            send_control(client.post(url.as_str()).timeout(timeout))
        })
        .await
        .expect_err("unsupported protocol must be terminal");
        assert_eq!(attempts, responses.len());
        assert_eq!(
            result
                .downcast_ref::<crate::dist::native::failure::ControlHttpFailure>()
                .map(|error| error.status),
            Some(http::StatusCode::NOT_IMPLEMENTED)
        );
        for (_, handler) in responses {
            handler.join().expect("control response server");
        }
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test(start_paused = true)]
    async fn assignment_does_not_replay_local_transport_like_failures() {
        use crate::build_runtime::{BlobDestinationError, LocalUploadError};
        use std::io::{Error, ErrorKind};
        for error in [
            anyhow::Error::new(Error::from(ErrorKind::BrokenPipe)).context(LocalUploadError),
            anyhow::Error::new(Error::from(ErrorKind::WouldBlock)).context(BlobDestinationError),
        ] {
            let mut error = Some(error);
            let mut attempts = 0;
            let result = replay_control::<u8, _, _>(Duration::from_secs(2), |_| {
                attempts += 1;
                std::future::ready(Err(error
                    .take()
                    .unwrap_or_else(|| anyhow::anyhow!("unexpected replay"))))
            })
            .await
            .expect_err("local IO is terminal");
            assert_eq!(attempts, 1);
            assert!(result.is::<LocalUploadError>() || result.is::<BlobDestinationError>());
        }
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn assignment_does_not_replay_complete_invalid_acknowledgement() -> Result<()> {
        let (invalid, handler) = mock_response(200, Vec::new(), None);
        let client = wreq::Client::builder().no_proxy().build()?;
        let mut attempts = 0;
        let result = replay_control::<u8, _, _>(Duration::from_secs(5), |timeout| {
            attempts += 1;
            send_control(client.post(invalid.as_str()).timeout(timeout))
        })
        .await;
        assert!(result.is_err_and(|error| error.is::<sccache_binary_codec::Error>()));
        assert_eq!(attempts, 1);
        handler.join().expect("invalid response server");
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test(start_paused = true)]
    async fn assignment_replay_bounds_stalled_acknowledgement() {
        let started = tokio::time::Instant::now();
        let mut attempts = 0;
        let result = replay_control::<u8, _, _>(Duration::from_millis(200), |_| {
            attempts += 1;
            std::future::pending()
        })
        .await;
        assert!(
            matches!(result, Err(error) if error.is::<crate::build_runtime::NativeServiceBusy>())
        );
        assert!(attempts >= 2);
        assert!(started.elapsed() <= Duration::from_millis(201));
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test]
    async fn control_errors_cannot_buffer_unbounded_bodies() {
        let (url, handler) = mock_response(500, vec![b'x'; ERROR_RESPONSE_LIMIT + 1], None);
        let client = wreq::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("test client");
        let result = send_control::<u8>(client.get(url.as_str())).await;
        assert!(result.unwrap_err().to_string().contains("exceeds"));
        handler.join().expect("response server");
    }

    #[cfg(feature = "dist-client")]
    #[tokio::test]
    async fn async_control_rejects_oversized_response_without_content_length_claim() {
        let payload = vec![b'x'; CONTROL_RESPONSE_LIMIT + 1];
        // A body larger than the control-plane limit must be rejected even
        // when the declared length is incorrect or missing.
        let (url, handler) = mock_response(200, payload, Some(CONTROL_RESPONSE_LIMIT + 1));
        let client = wreq::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("test client");
        let result = send_async::<Vec<u8>>(client.get(url.as_str())).await;
        assert!(result.unwrap_err().to_string().contains("exceeds"));
        handler.join().expect("response server");
    }

    #[cfg(feature = "dist-client")]
    #[tokio::test]
    async fn async_server_error_body_has_separate_smaller_budget() {
        let (url, handler) = mock_response(500, vec![b'x'; ERROR_RESPONSE_LIMIT + 1], None);
        let client = wreq::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("test client");
        let result = send_async::<u8>(client.get(url.as_str())).await;
        assert!(result.unwrap_err().to_string().contains("exceeds"));
        handler.join().expect("response server");
    }

    #[test]
    fn all_control_responses_are_bounded() {
        assert_eq!(response_limit(true), CONTROL_RESPONSE_LIMIT);
        assert_eq!(response_limit(false), ERROR_RESPONSE_LIMIT);
    }

    #[test]
    fn metadata_decoder_rejects_claimed_lengths_beyond_received_bytes() {
        let reported_length = sccache_binary_codec::encoding()
            .encode(&1_000_000_u64)
            .expect("encode length");
        assert!(decode_metadata::<Vec<u8>>(&reported_length).is_err());
        let encoded = sccache_binary_codec::encoding()
            .encode(&vec![1_u8, 2, 3])
            .expect("encode");
        assert_eq!(
            decode_metadata::<Vec<u8>>(&encoded).expect("valid metadata"),
            vec![1, 2, 3]
        );
        let mut trailing = encoded;
        trailing.push(0);
        assert!(decode_metadata::<Vec<u8>>(&trailing).is_err());
    }
}
