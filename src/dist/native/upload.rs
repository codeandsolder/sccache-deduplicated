//! Native upload orchestration and demand-driven body adapters.
//! Immutable files use completion-based I/O; IPC readers stay on their owning thread.
use super::{NativeCacheClient, codec, transport::RequestDeadline};
use crate::{
    build_runtime::{
        BlobEncoding, BlobRef,
        wire::{RoutedTreeOffer, UploadHeader},
    },
    dist::cluster_routes::Transfer,
};
use anyhow::{Context, Result, ensure};
use bincode::Options;
use bytes::Bytes;
use futures::StreamExt;
use serde::Serialize;
use std::{
    fs::File,
    io::{self, Cursor, Read, Seek},
    sync::mpsc,
    time::Instant,
};
use tokio::sync::oneshot;

const CHUNK: usize = 128 * 1024;

/// A replayable transport must not retry a broken immutable local source.
#[cfg(all(unix, feature = "native-store"))]
#[derive(Debug)]
pub(super) struct LocalUploadError;

#[cfg(all(unix, feature = "native-store"))]
impl std::fmt::Display for LocalUploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native local upload source failed")
    }
}

#[cfg(all(unix, feature = "native-store"))]
impl std::error::Error for LocalUploadError {}

enum Event {
    Read(oneshot::Sender<io::Result<Option<Bytes>>>),
    Complete(Result<Reply>),
}

struct Attempt {
    result: Result<Reply>,
    /// Bytes actually read from the caller's source, including the metadata.
    consumed: u64,
}

struct Reply {
    bytes: Vec<u8>,
    path: super::super::cluster_routes::ConnectionPath,
}

async fn reply(
    request: wreq::RequestBuilder,
    length: u64,
    limit: u64,
    demand: mpsc::Sender<Event>,
) -> Result<Reply> {
    let stream = futures::stream::unfold(Some(demand), |state| async move {
        let demand = state?;
        let (send, receive) = oneshot::channel();
        demand.send(Event::Read(send)).ok()?;
        match receive.await.ok()? {
            Ok(Some(bytes)) => Some((Ok(bytes), Some(demand))),
            Ok(None) => None,
            Err(error) => Some((Err(error), None)),
        }
    });
    reply_stream(request, length, limit, stream).await
}

async fn reply_stream(
    request: wreq::RequestBuilder,
    length: u64,
    limit: u64,
    stream: impl futures::Stream<Item = io::Result<Bytes>> + Send + 'static,
) -> Result<Reply> {
    let response = request
        .header(http::header::CONTENT_LENGTH, length)
        .body(wreq::Body::wrap_stream(stream))
        .send()
        .await?
        .error_for_status()?;
    let path = super::super::cluster_routes::ConnectionPath::from_response(&response);
    let mut bytes = Vec::new();
    let mut stream = std::pin::pin!(response.bytes_stream());
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        ensure!(
            (bytes.len() as u64).saturating_add(chunk.len() as u64) <= limit,
            "native upload response exceeds configured limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(Reply { bytes, path })
}

/// Only the calling thread reads the source, and only when the HTTP body is
/// polled. The stream never owns the IPC reader, even during cancellation.
fn send(
    request: wreq::RequestBuilder,
    length: u64,
    limit: u64,
    mut source: impl Read,
) -> Result<Attempt> {
    let runtime = crate::http_client::io_runtime()?;
    let (events, receive) = mpsc::channel();
    let demand = events.clone();
    runtime.spawn(async move {
        let result = reply(request, length, limit, demand).await;
        let _ = events.send(Event::Complete(result));
    });
    let mut consumed = 0_u64;
    let mut local_error = None;
    loop {
        match receive
            .recv()
            .context("native upload transport terminated")?
        {
            Event::Read(send) => {
                let remaining = length.saturating_sub(consumed);
                if remaining == 0 {
                    let _ = send.send(Ok(None));
                    continue;
                }
                let mut buffer = vec![0; usize::try_from(remaining.min(CHUNK as u64))?];
                let read = loop {
                    match source.read(&mut buffer) {
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        result => break result,
                    }
                };
                let result = match read {
                    Ok(0) => Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated native upload",
                    )),
                    Ok(count) => {
                        consumed += count as u64;
                        buffer.truncate(count);
                        Ok(Some(Bytes::from(buffer)))
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = &result {
                    local_error = Some(io::Error::new(error.kind(), error.to_string()));
                }
                let _ = send.send(result);
            }
            Event::Complete(result) => {
                return Ok(Attempt {
                    result: local_error.map_or(result, |error| Err(error.into())),
                    consumed,
                });
            }
        }
    }
}

/// Demand-driven immutable file upload. There is no synchronous producer,
/// no temporary copy, and at most one completion read per body poll.
#[cfg(all(unix, feature = "native-store"))]
async fn send_file(
    request: wreq::RequestBuilder,
    header: Bytes,
    file: std::sync::Arc<std::fs::File>,
    size: u64,
    limit: u64,
    activity: Option<crate::dist::cluster_routes::interface::Activity>,
) -> Result<Attempt> {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    };
    let length = size
        .checked_add(header.len() as u64)
        .context("native upload length overflow")?;
    let consumed = Arc::new(AtomicU64::new(0));
    let local_error = Arc::new(Mutex::new(None));
    let count = Arc::clone(&consumed);
    let errors = Arc::clone(&local_error);
    let stream = futures::stream::try_unfold(
        (Some(header), file, 0_u64, activity),
        move |(header, file, offset, mut activity)| {
            let count = Arc::clone(&count);
            let errors = Arc::clone(&errors);
            async move {
                let (bytes, next) = if let Some(header) = header {
                    (header, offset)
                } else if offset < size {
                    let width = usize::try_from((size - offset).min(CHUNK as u64))
                        .map_err(io::Error::other)?;
                    match crate::build_runtime::read_file_at(Arc::clone(&file), offset, width, ())
                        .await
                    {
                        Ok((bytes, ())) => (Bytes::from(bytes), offset + width as u64),
                        Err(error) => {
                            let description = format!("{error:#}");
                            *errors
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                Some(error.context(LocalUploadError));
                            return Err(io::Error::other(description));
                        }
                    }
                } else {
                    return Ok(None);
                };
                count.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                if let Some(activity) = &mut activity {
                    activity.bytes(bytes.len() as u64);
                }
                Ok(Some((bytes, (None, file, next, activity))))
            }
        },
    );
    let result = reply_stream(request, length, limit, stream).await;
    let local_error = local_error
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    Ok(Attempt {
        result: local_error.map_or(result, Err),
        consumed: consumed.load(Ordering::Relaxed),
    })
}

#[derive(Clone, Copy)]
struct UploadTarget<'a> {
    worker: crate::build_runtime::PeerId,
    routes: &'a sccache_peer_identity::RouteSet,
    path: &'a str,
}

impl<'a> UploadTarget<'a> {
    fn tree(offer: &'a RoutedTreeOffer) -> Self {
        Self {
            worker: offer.worker,
            routes: &offer.routes,
            path: "/api/v1/distserver/tree_upload",
        }
    }

    fn principal(self) -> (crate::build_runtime::PeerId, sccache_cluster_identity::Role) {
        (self.worker, sccache_cluster_identity::Role::Worker)
    }

    fn routes(
        self,
        client: &NativeCacheClient,
        length: u64,
    ) -> Vec<crate::dist::cluster_routes::Route> {
        let (peer, role) = self.principal();
        client.routes.prime(peer, role, self.routes);
        client
            .routes
            .ordered_transfer(peer, role, self.routes, Transfer::Upload(length))
    }

    fn request(
        self,
        client: &NativeCacheClient,
        address: crate::dist::cluster_routes::Route,
    ) -> Result<wreq::RequestBuilder> {
        let (peer, role) = self.principal();
        client
            .routes
            .endpoint(peer, role, address)?
            .request(http::Method::POST, self.path)
            .map(|request| request.header(http::header::CONTENT_TYPE, "application/octet-stream"))
    }
}

struct UploadObservation {
    peer: crate::build_runtime::PeerId,
    role: sccache_cluster_identity::Role,
    address: crate::dist::cluster_routes::Route,
    length: u64,
    header_length: usize,
    started: Instant,
    local: Option<std::net::IpAddr>,
    evidence: Option<crate::dist::cluster_routes::interface::Evidence>,
}

impl NativeCacheClient {
    /// Compress a new blob once and upload the encoded representation.
    /// The receiving worker verifies the original digest while retaining the exact
    /// compressed bytes; no transfer-side recompression is necessary.
    ///
    /// # Errors
    /// Returns an error on transport or verification failure.
    pub fn upload(
        &self,
        offer: &RoutedTreeOffer,
        blob: BlobRef,
        reader: impl Read + Send + 'static,
    ) -> Result<()> {
        let mut encoded = tempfile::tempfile()?;
        let reference =
            crate::build_runtime::encode_native_blob(reader, &mut encoded, Some(blob.size))?;
        ensure!(
            reference == blob,
            "native upload content digest or length mismatch"
        );
        encoded.rewind()?;
        self.upload_stored_file(offer, blob, BlobEncoding::ZstdChunks, encoded)
    }

    /// Transfer an immutable physical CAS payload as supplied, including its
    /// explicit raw or Zstd encoding. The receiver verifies decoded identity.
    ///
    /// # Errors
    /// Returns an error for a missing physical file or rejected transfer.
    pub fn upload_stored_file(
        &self,
        offer: &RoutedTreeOffer,
        blob: BlobRef,
        encoding: BlobEncoding,
        file: File,
    ) -> Result<()> {
        ensure!(
            offer.routes.valid() && offer.missing.contains(&blob),
            "invalid or undeclared tree upload"
        );
        #[cfg(all(unix, feature = "native-store"))]
        {
            crate::http_client::io_runtime()?
                .block_on(self.upload_stored_file_async(offer, blob, encoding, file))
        }
        #[cfg(not(all(unix, feature = "native-store")))]
        {
            let size = file.metadata()?.len();
            if encoding == BlobEncoding::Raw {
                ensure!(size == blob.size, "native raw upload size mismatch");
            }
            self.send_stream_to(
                UploadTarget::tree(offer),
                &UploadHeader {
                    ticket: offer.ticket,
                    blob,
                    encoding: encoding as u8,
                },
                size,
                file,
            )?;
            Ok(())
        }
    }

    pub(in crate::dist) fn upload_origin_input(
        &self,
        offer: &RoutedTreeOffer,
        blob: BlobRef,
        reader: impl Read,
    ) -> Result<()> {
        ensure!(
            offer.routes.valid() && offer.missing.as_slice() == [blob],
            "invalid routed origin input offer"
        );
        self.send_stream_to(
            UploadTarget::tree(offer),
            &UploadHeader {
                ticket: offer.ticket,
                blob,
                encoding: BlobEncoding::Raw as u8,
            },
            blob.size,
            reader,
        )?;
        Ok(())
    }

    fn send_stream_to(
        &self,
        target: UploadTarget<'_>,
        metadata: &impl Serialize,
        size: u64,
        mut reader: impl Read,
    ) -> Result<Vec<u8>> {
        let header = codec()
            .with_limit(self.metadata_limit)
            .serialize(metadata)?;
        let length = size
            .checked_add(u64::try_from(header.len())?)
            .context("native upload length overflow")?;
        let (peer, role) = target.principal();
        let deadline = RequestDeadline::new(self.timeout)?;
        let addresses = target.routes(self, length);
        let mut last_error = None;
        for address in addresses {
            let remaining = deadline.remaining()?;
            let request = target.request(self, address)?.timeout(remaining);
            let started = Instant::now();
            let local = self.routes.local_source(peer, role, address);
            let tracked = crate::dist::cluster_routes::interface::TrackedReader::new(
                Cursor::new(&header).chain(&mut reader),
                local,
                Transfer::Upload(length),
                address.source.map(|local| {
                    sccache_peer_identity::NetworkPath::new(local, address.address.ip())
                }),
            );
            let evidence = tracked.evidence();
            let attempt = send(request, length, self.metadata_limit, tracked)?;
            match self.record_upload_attempt(
                UploadObservation {
                    peer,
                    role,
                    address,
                    length,
                    header_length: header.len(),
                    started,
                    local,
                    evidence,
                },
                attempt,
            )? {
                std::ops::ControlFlow::Break(bytes) => return Ok(bytes),
                std::ops::ControlFlow::Continue(error) => last_error = Some(error),
            }
        }
        Err(last_error.context("native upload route unavailable")?)
    }

    fn record_upload_attempt(
        &self,
        observation: UploadObservation,
        attempt: Attempt,
    ) -> Result<std::ops::ControlFlow<Vec<u8>, anyhow::Error>> {
        let UploadObservation {
            peer,
            role,
            address,
            length,
            header_length,
            started,
            local,
            evidence,
        } = observation;
        match attempt.result {
            Ok(mut response) => {
                if response.path.local == local {
                    response.path.quality =
                        evidence.map_or(response.path.quality, |sample| sample.quality());
                }
                // An already-provisioned package can return before reading
                // the entire archive; it supplies no full-body rate sample.
                if attempt.consumed == length {
                    self.routes.transferred(
                        peer,
                        role,
                        address,
                        Transfer::Upload(length),
                        started.elapsed(),
                        response.path,
                    );
                }
                Ok(std::ops::ControlFlow::Break(response.bytes))
            }
            Err(error) => {
                let transport = error.downcast_ref::<wreq::Error>();
                let connect = transport.is_some_and(wreq::Error::is_connect);
                let interrupted = transport.is_some_and(super::interrupted_http);
                if interrupted {
                    self.routes.failed(peer, role, address);
                }
                // Before any request body is polled, the server cannot
                // consume a ticket/claim. A proven connect failure may
                // also replay metadata, but never a consumed source byte.
                if interrupted
                    && (attempt.consumed == 0
                        || (connect && attempt.consumed <= header_length as u64))
                {
                    Ok(std::ops::ControlFlow::Continue(error))
                } else {
                    Err(error)
                }
            }
        }
    }

    #[cfg(all(unix, feature = "native-store"))]
    pub(super) async fn upload_stored_file_async(
        &self,
        offer: &RoutedTreeOffer,
        blob: BlobRef,
        encoding: BlobEncoding,
        file: File,
    ) -> Result<()> {
        self.send_file_to_async(
            UploadTarget::tree(offer),
            &UploadHeader {
                ticket: offer.ticket,
                blob,
                encoding: encoding as u8,
            },
            file,
            (encoding == BlobEncoding::Raw).then_some(blob.size),
        )
        .await?;
        Ok(())
    }

    #[cfg(all(unix, feature = "native-store"))]
    pub(super) async fn send_package_file(
        &self,
        target: (
            crate::build_runtime::PeerId,
            &sccache_peer_identity::RouteSet,
        ),
        path: &str,
        source: crate::build_runtime::PackageSource,
        file: File,
    ) -> Result<Vec<u8>> {
        self.send_file_to_async(
            UploadTarget {
                worker: target.0,
                routes: target.1,
                path,
            },
            &source,
            file,
            Some(source.size),
        )
        .await
    }

    #[cfg(all(unix, feature = "native-store"))]
    async fn send_file_to_async(
        &self,
        target: UploadTarget<'_>,
        metadata: &(impl Serialize + Sync),
        file: File,
        expected_size: Option<u64>,
    ) -> Result<Vec<u8>> {
        let (file, size) = tokio::task::spawn_blocking(move || {
            let size = file.metadata().context(LocalUploadError)?.len();
            Ok::<_, anyhow::Error>((std::sync::Arc::new(file), size))
        })
        .await??;
        ensure!(
            expected_size.is_none_or(|expected| size == expected),
            "native file upload size mismatch"
        );
        let header = bytes::Bytes::from(
            codec()
                .with_limit(self.metadata_limit)
                .serialize(metadata)?,
        );
        let length = size
            .checked_add(header.len() as u64)
            .context("native upload length overflow")?;
        let (peer, role) = target.principal();
        let deadline = RequestDeadline::new(self.timeout)?;
        let mut last_error = None;
        for address in target.routes(self, length) {
            let remaining = deadline.remaining()?;
            let request = target.request(self, address)?.timeout(remaining);
            let started = Instant::now();
            let local = self.routes.local_source(peer, role, address);
            let activity = crate::dist::cluster_routes::interface::activity(
                local,
                Transfer::Upload(length),
                address.source.map(|local| {
                    sccache_peer_identity::NetworkPath::new(local, address.address.ip())
                }),
            );
            let evidence = activity
                .as_ref()
                .map(crate::dist::cluster_routes::interface::Activity::evidence);
            let attempt = send_file(
                request,
                header.clone(),
                std::sync::Arc::clone(&file),
                size,
                self.metadata_limit,
                activity,
            )
            .await?;
            match self.record_upload_attempt(
                UploadObservation {
                    peer,
                    role,
                    address,
                    length,
                    header_length: header.len(),
                    started,
                    local,
                    evidence,
                },
                attempt,
            )? {
                std::ops::ControlFlow::Break(bytes) => return Ok(bytes),
                std::ops::ControlFlow::Continue(error) => last_error = Some(error),
            }
        }
        Err(last_error.context("native upload route unavailable")?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    async fn receive_request(stream: &mut tokio::net::TcpStream, expected: &[u8]) -> Result<()> {
        use tokio::io::AsyncReadExt;
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(stream.read_u8().await?);
            ensure!(headers.len() <= 16 * 1024, "oversized request headers");
        }
        let mut actual = vec![0; expected.len()];
        stream.read_exact(&mut actual).await?;
        assert_eq!(actual, expected);
        Ok(())
    }

    #[cfg(all(unix, feature = "native-store"))]
    #[tokio::test]
    async fn refused_connection_does_not_read_immutable_file() -> Result<()> {
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = socket.local_addr()?;
        drop(socket);
        let request = wreq::Client::builder()
            .no_proxy()
            .build()?
            .post(format!("http://{address}/upload"))
            .timeout(std::time::Duration::from_secs(2));
        // A declared but absent payload would return a local truncation
        // error if the stream were read before a connection exists.
        let file = std::sync::Arc::new(tempfile::tempfile()?);
        let attempt = send_file(
            request,
            Bytes::from_static(b"metadata"),
            file,
            1 << 20,
            1024,
            None,
        )
        .await?;
        assert!(attempt.result.is_err());
        assert_eq!(attempt.consumed, 0);
        Ok(())
    }

    #[cfg(all(unix, feature = "native-store"))]
    #[tokio::test]
    async fn immutable_file_body_reads_exact_positional_range() -> Result<()> {
        use std::{
            io::{Seek, SeekFrom, Write},
            sync::Arc,
        };
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let bytes = (0..(3 * CHUNK + 17))
            .map(|index| u8::try_from(index % 251).unwrap_or_default())
            .collect::<Vec<_>>();
        let mut file = tempfile::tempfile()?;
        file.write_all(&bytes)?;
        file.seek(SeekFrom::Start(123))?;
        let file = Arc::new(file);
        let expected = [b"metadata".as_slice(), &bytes].concat();
        let size = bytes.len() as u64;
        let length = expected.len();
        let receiver = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            receive_request(&mut stream, &expected).await?;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .await?;
            Ok::<_, anyhow::Error>(())
        });
        let request = wreq::Client::builder()
            .no_proxy()
            .build()?
            .post(format!("http://{address}/upload"))
            .timeout(std::time::Duration::from_secs(5));
        let attempt = send_file(
            request,
            Bytes::from_static(b"metadata"),
            Arc::clone(&file),
            size,
            1024,
            None,
        )
        .await?;
        assert_eq!(attempt.result?.bytes, b"OK");
        assert_eq!(attempt.consumed, length as u64);
        receiver.await??;
        assert_eq!((&*file).stream_position()?, 123);
        Ok(())
    }

    #[tokio::test]
    async fn busy_retry_replays_only_explicit_admission_rejections() -> Result<()> {
        use std::{
            sync::atomic::{AtomicUsize, Ordering},
            time::Duration,
        };
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let url = format!("http://{}/upload", listener.local_addr()?);
        let receiver = tokio::spawn(async move {
            for response in [
                "503 Service Unavailable",
                "503 Service Unavailable",
                "200 OK",
                "409 Conflict",
            ] {
                let (mut stream, _) = listener.accept().await?;
                receive_request(&mut stream, b"payload").await?;
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {response}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await?;
            }
            Ok::<_, anyhow::Error>(())
        });
        let client = wreq::Client::builder().no_proxy().build()?;
        let count = AtomicUsize::new(0);
        let attempt = || async {
            count.fetch_add(1, Ordering::Relaxed);
            client
                .post(&url)
                .body("payload")
                .send()
                .await?
                .error_for_status()?;
            Ok(())
        };
        super::super::retry_busy(Duration::from_secs(3), attempt).await?;
        assert_eq!(count.load(Ordering::Relaxed), 3);
        assert!(
            super::super::retry_busy(Duration::from_secs(3), attempt)
                .await
                .is_err()
        );
        assert_eq!(count.load(Ordering::Relaxed), 4);
        receiver.await??;
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    #[tokio::test]
    async fn publication_retry_recovers_lost_response_but_not_conflict() -> Result<()> {
        use std::{
            sync::atomic::{AtomicUsize, Ordering},
            time::Duration,
        };
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let url = format!("http://{}/upload", listener.local_addr()?);
        let receiver = tokio::spawn(async move {
            for response in [
                None,
                Some("503 Service Unavailable"),
                Some("200 OK"),
                Some("409 Conflict"),
            ] {
                let (mut stream, _) = listener.accept().await?;
                receive_request(&mut stream, b"payload").await?;
                // The first complete request is consumed but its acknowledgement
                // is lost. The next request meets an in-flight replay.
                if let Some(response) = response {
                    stream.write_all(
                        format!("HTTP/1.1 {response}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
                    ).await?;
                }
            }
            Ok::<_, anyhow::Error>(())
        });
        let client = wreq::Client::builder().no_proxy().build()?;
        let count = AtomicUsize::new(0);
        let attempt = || async {
            count.fetch_add(1, Ordering::Relaxed);
            client
                .post(&url)
                .body("payload")
                .send()
                .await?
                .error_for_status()?;
            Ok(())
        };
        super::super::retry_publication(
            std::time::Instant::now() + Duration::from_secs(3),
            attempt,
        )
        .await?;
        assert_eq!(count.load(Ordering::Relaxed), 3);
        assert!(
            super::super::retry_publication(
                std::time::Instant::now() + Duration::from_secs(3),
                attempt
            )
            .await
            .is_err()
        );
        assert_eq!(count.load(Ordering::Relaxed), 4);
        receiver.await??;
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    #[tokio::test]
    async fn publication_does_not_retry_local_truncation() -> Result<()> {
        let mut attempts = 0;
        let error = super::super::retry_publication(
            Instant::now() + std::time::Duration::from_secs(2),
            || {
                attempts += 1;
                std::future::ready(Err::<(), _>(
                    anyhow::Error::from(io::Error::from(io::ErrorKind::UnexpectedEof))
                        .context(LocalUploadError),
                ))
            },
        )
        .await
        .expect_err("broken immutable source must fail");
        assert_eq!(attempts, 1);
        assert!(error.is::<LocalUploadError>());
        Ok(())
    }

    #[tokio::test]
    async fn busy_retry_bounds_in_flight_attempt() {
        let error = super::super::retry_busy(std::time::Duration::from_millis(10), || {
            std::future::pending::<Result<()>>()
        })
        .await
        .expect_err("pending attempt must expire");
        assert!(
            error
                .downcast_ref::<tokio::time::error::Elapsed>()
                .is_some()
        );
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    #[tokio::test]
    #[ignore = "controlled immutable HTTP output pipeline benchmark"]
    async fn benchmark_immutable_output_pipeline() -> Result<()> {
        use std::{
            io::Write,
            num::NonZeroUsize,
            sync::Arc,
            time::{Duration, Instant},
        };
        use tokio::io::AsyncWriteExt;
        const COUNT: usize = 32;
        let bytes = vec![0x5a; CHUNK];
        let mut file = tempfile::tempfile()?;
        file.write_all(&bytes)?;
        let file = Arc::new(file);
        let expected = Arc::<[u8]>::from([b"metadata".as_slice(), &bytes].concat());
        for width in [1, 2, 4, 8] {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let url = format!("http://{}/upload", listener.local_addr()?);
            let expected = Arc::clone(&expected);
            let receiver = tokio::spawn(async move {
                let mut tasks = tokio::task::JoinSet::new();
                for _ in 0..COUNT {
                    let (mut stream, _) = listener.accept().await?;
                    let expected = Arc::clone(&expected);
                    tasks.spawn(async move {
                        receive_request(&mut stream, &expected).await?;
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
                        Ok::<_, anyhow::Error>(())
                    });
                }
                while let Some(task) = tasks.join_next().await {
                    task??;
                }
                Ok::<_, anyhow::Error>(())
            });
            let client = wreq::Client::builder().no_proxy().build()?;
            let start = Instant::now();
            super::super::map_bounded(
                0..COUNT,
                NonZeroUsize::new(width).context("zero width")?,
                |_| {
                    let request = client.post(&url).timeout(Duration::from_secs(5));
                    let file = Arc::clone(&file);
                    async move {
                        send_file(
                            request,
                            Bytes::from_static(b"metadata"),
                            file,
                            CHUNK as u64,
                            1024,
                            None,
                        )
                        .await?
                        .result?;
                        Ok(())
                    }
                },
            )
            .await?;
            receiver.await??;
            println!(
                "OUTPUT_PIPELINE width={width} requests={COUNT} bytes={} service_delay_ms=5 wall_ms={:.3}",
                COUNT * CHUNK,
                start.elapsed().as_secs_f64() * 1000.0
            );
        }
        Ok(())
    }

    #[test]
    fn refused_connection_does_not_read_nonseekable_source() -> Result<()> {
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = socket.local_addr()?;
        drop(socket);
        let request = wreq::Client::builder()
            .no_proxy()
            .build()?
            .post(format!("http://{address}/upload"))
            .timeout(std::time::Duration::from_secs(2));
        let mut bytes = &b"unconsumed bytes"[..];
        let attempt = send(request, bytes.len() as u64, 1024, &mut bytes)?;
        assert!(attempt.result.is_err());
        assert_eq!(attempt.consumed, 0);
        assert_eq!(bytes, b"unconsumed bytes");
        Ok(())
    }
}
