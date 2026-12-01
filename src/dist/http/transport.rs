//! Distributed HTTP transport policy.
//!
//! Control-plane replies have bounded memory and strict request deadlines.
//! Build artifacts travel through the native content store.
use crate::errors::{Context, Result, anyhow};
use bincode::Options;
#[cfg(all(test, feature = "dist-server"))]
use std::io::Read;
#[cfg(any(feature = "dist-client", feature = "dist-server", test))]
use std::time::Duration;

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

/// Decode bincode with the same fixed-width wire encoding as the original
/// protocol, but restrict the deserializer to bytes actually received. This
/// prevents length prefixes from claiming unbounded allocation independently
/// of the HTTP body budget.
pub(super) fn decode_bincode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> bincode::Result<T> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .with_limit(bytes.len() as u64)
        .deserialize(bytes)
}

/// Read at most a policy budget, independent of Content-Length and without
/// preallocating from peer-supplied lengths. Used for both inbound control RPCs
/// and the synchronous client side.
#[cfg(feature = "dist-server")]
#[derive(Debug)]
pub(super) enum BoundedReadError {
    AlreadyExtracted,
    Io(std::io::Error),
    TooLarge,
}

#[cfg(all(test, feature = "dist-server"))]
pub(super) fn read_bounded(
    mut input: impl Read,
    limit: usize,
) -> std::result::Result<Vec<u8>, BoundedReadError> {
    let mut body = Vec::new();
    input
        .by_ref()
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut body)
        .map_err(BoundedReadError::Io)?;
    if body.len() > limit {
        return Err(BoundedReadError::TooLarge);
    }
    Ok(body)
}

#[cfg(feature = "dist-server")]
pub(super) const CONTROL_REQUEST_LIMIT: usize = CONTROL_RESPONSE_LIMIT;

fn check_advertised_length(length: Option<u64>, limit: usize) -> Result<()> {
    if length.is_some_and(|len| len > limit as u64) {
        anyhow::bail!("distributed HTTP response exceeds {limit} bytes");
    }
    Ok(())
}

#[cfg(feature = "dist-client")]
pub async fn send_async<T: serde::de::DeserializeOwned>(req: wreq::RequestBuilder) -> Result<T> {
    send(req.timeout(Duration::from_secs(90))).await
}

#[cfg(feature = "dist-server")]
pub(super) async fn send_control<T: serde::de::DeserializeOwned>(
    req: wreq::RequestBuilder,
) -> Result<T> {
    send(req).await
}

// This typed refusal is distinct from an ambiguous connection failure and
// from a definitive invalid assignment. Preserve the bounded response body.
#[derive(Debug)]
struct ControlBusy(String);

impl std::fmt::Display for ControlBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ControlBusy {}

#[cfg(feature = "dist-server")]
pub(super) fn assignment_transport_failed(error: &anyhow::Error) -> bool {
    error.downcast_ref::<wreq::Error>().is_some_and(|error| {
        // Wreq exposes interrupted response-body streams as decode errors.
        // Bincode decoding below has a separate error type and is not replayed.
        error.is_connect()
            || error.is_timeout()
            || error.is_body()
            || error.is_request()
            || error.is_decode()
    })
}

#[cfg(feature = "dist-server")]
fn assignment_retryable(error: &anyhow::Error) -> bool {
    error.is::<ControlBusy>()
        || assignment_transport_failed(error)
        || error.is::<tokio::time::error::Elapsed>()
}

/// Replay only an idempotent assignment, with a single overall deadline.
/// Split the budget so a stalled route cannot consume every attempt.
#[cfg(feature = "dist-server")]
pub(super) async fn replay_assignment<T, F, Fut>(timeout: Duration, mut attempt: F) -> Result<T>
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
            Err(error) if assignment_retryable(&error) => {
                let remaining = timeout.saturating_sub(started.elapsed());
                if remaining <= delay {
                    return Err(error).context(crate::build_runtime::NativeServiceBusy);
                }
                log::debug!(
                    "replaying native assignment after uncertain or busy response: {error:#}"
                );
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_millis(250));
            }
            result => return result,
        }
    }
}

async fn send<T: serde::de::DeserializeOwned>(req: wreq::RequestBuilder) -> Result<T> {
    use futures::StreamExt;
    let res = req.send().await?;
    let status = res.status();
    let limit = response_limit(status.is_success());
    let bytes = {
        check_advertised_length(res.content_length(), limit)?;
        let mut body = Vec::new();
        let mut stream = std::pin::pin!(res.bytes_stream());
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            let total = body
                .len()
                .checked_add(chunk.len())
                .ok_or_else(|| anyhow!("distributed HTTP response size overflow"))?;
            if total > limit {
                anyhow::bail!("distributed HTTP response exceeds {limit} bytes");
            }
            body.extend_from_slice(&chunk);
        }
        bytes::Bytes::from(body)
    };
    if !status.is_success() {
        let message = format!(
            "Error {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&bytes)
        );
        if status == http::StatusCode::SERVICE_UNAVAILABLE {
            return Err(ControlBusy(message).into());
        }
        if status.is_client_error() {
            anyhow::bail!(crate::errors::HttpClientError(message));
        }
        anyhow::bail!(message);
    }
    decode_bincode(&bytes).context("failed to decode distributed HTTP response")
}

#[cfg(test)]
mod tests {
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
        let result: u8 = replay_assignment(Duration::from_secs(5), |timeout| {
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
        let result = replay_assignment::<u8, _, _>(Duration::from_secs(5), |timeout| {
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
    async fn assignment_does_not_replay_complete_invalid_acknowledgement() -> Result<()> {
        let (invalid, handler) = mock_response(200, Vec::new(), None);
        let client = wreq::Client::builder().no_proxy().build()?;
        let mut attempts = 0;
        let result = replay_assignment::<u8, _, _>(Duration::from_secs(5), |timeout| {
            attempts += 1;
            send_control(client.post(invalid.as_str()).timeout(timeout))
        })
        .await;
        assert!(result.is_err_and(|error| error.downcast_ref::<bincode::ErrorKind>().is_some()));
        assert_eq!(attempts, 1);
        handler.join().expect("invalid response server");
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[tokio::test(start_paused = true)]
    async fn assignment_replay_bounds_stalled_acknowledgement() {
        let started = tokio::time::Instant::now();
        let mut attempts = 0;
        let result = replay_assignment::<u8, _, _>(Duration::from_millis(200), |_| {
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

    #[cfg(feature = "dist-server")]
    #[test]
    fn inbound_body_limit_applies_with_or_without_content_length() {
        let maximum = 100;
        let valid = read_bounded(std::io::Cursor::new(vec![0; maximum]), maximum)
            .expect("body exactly at limit");
        assert_eq!(valid.len(), maximum);
        let oversized = read_bounded(std::io::Cursor::new(vec![0; maximum + 1]), maximum);
        assert!(matches!(
            oversized.expect_err("body over budget"),
            BoundedReadError::TooLarge
        ));
    }

    #[cfg(feature = "dist-server")]
    #[test]
    fn io_invalid_data_is_not_confused_with_size_limit() {
        struct BrokenReader;
        impl Read for BrokenReader {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "malformed transfer framing",
                ))
            }
        }
        assert!(matches!(
            read_bounded(BrokenReader, 100),
            Err(BoundedReadError::Io(error))
                if error.kind() == std::io::ErrorKind::InvalidData
        ));
    }

    #[test]
    fn bincode_decoder_rejects_claimed_lengths_beyond_received_bytes() {
        let reported_length = 1_000_000_u64.to_le_bytes();
        assert!(decode_bincode::<Vec<u8>>(&reported_length).is_err());
        let encoded = bincode::serialize(&vec![1_u8, 2, 3]).expect("encode");
        assert_eq!(
            decode_bincode::<Vec<u8>>(&encoded).expect("valid bincode"),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn advertised_body_limit_rejects_only_oversized_responses() {
        assert!(check_advertised_length(None, 8).is_ok());
        assert!(check_advertised_length(Some(8), 8).is_ok());
        assert!(check_advertised_length(Some(9), 8).is_err());
    }
}
