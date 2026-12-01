//! Distributed HTTP transport policy.
//!
//! Control-plane replies have bounded memory and strict request deadlines.
//! Build artifacts travel through the native content store.
use crate::errors::{Context, Result};
use bincode::Options;
#[cfg(any(feature = "dist-client", test))]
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
pub(super) const CONTROL_REQUEST_LIMIT: usize = CONTROL_RESPONSE_LIMIT;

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

async fn send<T: serde::de::DeserializeOwned>(req: wreq::RequestBuilder) -> Result<T> {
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
    fn bincode_decoder_rejects_claimed_lengths_beyond_received_bytes() {
        let reported_length = 1_000_000_u64.to_le_bytes();
        assert!(decode_bincode::<Vec<u8>>(&reported_length).is_err());
        let encoded = bincode::serialize(&vec![1_u8, 2, 3]).expect("encode");
        assert_eq!(
            decode_bincode::<Vec<u8>>(&encoded).expect("valid bincode"),
            vec![1, 2, 3]
        );
    }
}
