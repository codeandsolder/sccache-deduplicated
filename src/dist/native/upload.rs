//! Native upload orchestration and demand-driven body adapters.
//! Immutable files use completion-based I/O; IPC readers stay on their owning thread.
use super::{NativeCacheClient, transport::RequestDeadline};
use crate::{
    build_runtime::{
        BlobEncoding, BlobRef, BlobWireEncoder, LocalUploadError,
        wire::{RoutedTreeOffer, TreeUploadReply, UploadHeader},
    },
    dist::cluster_routes::Transfer,
};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use std::{
    fs::File,
    io::{self, Cursor, Read, Seek},
    sync::mpsc,
    time::Instant,
};
use tokio::sync::oneshot;

const CHUNK: usize = 128 * 1024;

#[derive(Clone, Copy)]
struct BodyLength {
    estimate: u64,
    exact: Option<u64>,
}

impl BodyLength {
    const fn new(estimate: u64, framed: bool) -> Self {
        Self {
            estimate,
            exact: if framed { None } else { Some(estimate) },
        }
    }
}

/// Apply the same deadline and action cancellation to in-process ingestion.
#[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
struct LocalReader<R> {
    reader: R,
    deadline: RequestDeadline,
    action: Option<super::action::ActionControl>,
}

#[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
impl<R: Read> Read for LocalReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.deadline.remaining().map_err(io::Error::other)?;
        if let Some(action) = &self.action {
            action.check().map_err(io::Error::other)?;
        }
        self.reader.read(out)
    }
}

/// A caller-owned reader stays on its IPC thread. The encoded frame is
/// generated only when HTTP asks for it; at most one frame is retained.
struct WireReader<R> {
    reader: R,
    encoder: BlobWireEncoder,
    pending: Cursor<Vec<u8>>,
    eof: bool,
}

impl<R: Read> WireReader<R> {
    fn new(reader: R, size: u64) -> Result<Self> {
        let (encoder, header) = BlobWireEncoder::new(size)?;
        Ok(Self {
            reader,
            encoder,
            pending: Cursor::new(header.to_vec()),
            eof: false,
        })
    }
}

impl<R: Read> Read for WireReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.eof {
            return Ok(0);
        }
        let count = self.pending.read(out)?;
        if count != 0 {
            return Ok(count);
        }
        let size = self.encoder.next_frame_size();
        if size == 0 {
            // The producer must supply exactly the declared logical bytes.
            let mut extra = [0];
            loop {
                match self.reader.read(&mut extra) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Ok(0) => {
                        self.eof = true;
                        return Ok(0);
                    }
                    Ok(_) => return Err(io::Error::other("native upload exceeds declared size")),
                    Err(error) => return Err(error),
                }
            }
        }
        let mut bytes = vec![0; size];
        self.reader.read_exact(&mut bytes)?;
        self.pending = Cursor::new(self.encoder.frame(&bytes).map_err(io::Error::other)?);
        self.pending.read(out)
    }
}

/// Only a proven local route bypasses compression; an unknown source does
/// not imply locality (in particular, a tailnet address may be remote).
fn local_route(
    address: super::super::cluster_routes::Route,
    source: Option<std::net::IpAddr>,
) -> bool {
    let remote = address.address.ip().to_canonical();
    remote.is_loopback() || source.is_some_and(|ip| ip.to_canonical() == remote)
}

#[cfg(all(unix, feature = "native-store"))]
struct FileHeaders {
    stored: Bytes,
    framed: Option<Bytes>,
}

#[cfg(all(unix, feature = "native-store"))]
impl FileHeaders {
    fn for_route(
        &self,
        address: super::super::cluster_routes::Route,
        local: Option<std::net::IpAddr>,
    ) -> (Bytes, bool) {
        self.framed
            .as_ref()
            .filter(|_| !local_route(address, local))
            .map_or_else(
                || (self.stored.clone(), false),
                |header| (header.clone(), true),
            )
    }
}

enum Event {
    Read(oneshot::Sender<io::Result<Option<Bytes>>>),
    Complete(Result<Reply>),
}

struct Attempt {
    result: Result<Reply>,
    /// Encoded body bytes produced, including the metadata.
    consumed: u64,
    complete: bool,
}

struct Reply {
    bytes: Vec<u8>,
    path: super::super::cluster_routes::ConnectionPath,
}

fn demand_stream(demand: mpsc::Sender<Event>) -> impl futures::Stream<Item = io::Result<Bytes>> {
    futures::stream::unfold(Some(demand), |state| async move {
        let demand = state?;
        let (send, receive) = oneshot::channel();
        if demand.send(Event::Read(send)).is_err() {
            return Some((
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "native upload producer disconnected",
                )),
                None,
            ));
        }
        match receive.await {
            Ok(Ok(Some(bytes))) => Some((Ok(bytes), Some(demand))),
            Ok(Ok(None)) => None,
            Ok(Err(error)) => Some((Err(error), None)),
            Err(_) => Some((
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "native upload producer abandoned read",
                )),
                None,
            )),
        }
    })
}

async fn reply(
    request: wreq::RequestBuilder,
    length: BodyLength,
    limit: u64,
    demand: mpsc::Sender<Event>,
) -> Result<Reply> {
    reply_stream(request, length, limit, demand_stream(demand)).await
}

async fn reply_stream(
    request: wreq::RequestBuilder,
    length: BodyLength,
    limit: u64,
    stream: impl futures::Stream<Item = io::Result<Bytes>> + Send + 'static,
) -> Result<Reply> {
    let request = if let Some(exact) = length.exact {
        request.header(http::header::CONTENT_LENGTH, exact)
    } else {
        // Advisory size for interface admission only, not a wire length.
        request.header("X-Sccache-Body-Estimate", length.estimate)
    };
    let response = request
        .body(wreq::Body::wrap_stream(stream))
        .send()
        .await?
        .error_for_status()?;
    let path = super::super::cluster_routes::ConnectionPath::from_response(&response);
    let bytes =
        crate::http_client::read_bounded_bytes_async(response, usize::try_from(limit)?).await?;
    Ok(Reply { bytes, path })
}

/// Only the calling thread reads the source, and only when the HTTP body is
/// polled. The stream never owns the IPC reader, even during cancellation.
fn send(
    request: wreq::RequestBuilder,
    length: BodyLength,
    limit: u64,
    mut source: impl Read,
    action: Option<super::action::ActionControl>,
) -> Result<Attempt> {
    let runtime = crate::http_client::io_runtime()?;
    let (events, receive) = mpsc::channel();
    let demand = events.clone();
    let _task = crate::util::spawn_on(runtime, async move {
        let work = reply(request, length, limit, demand);
        let result = if let Some(action) = action {
            action.run(work).await
        } else {
            work.await
        };
        let _ = events.send(Event::Complete(result));
    });
    let mut consumed = 0_u64;
    let mut complete = false;
    let mut local_error: Option<anyhow::Error> = None;
    loop {
        let event = match receive.recv() {
            Ok(event) => event,
            Err(error) => {
                return Err(local_error.unwrap_or_else(|| {
                    anyhow::Error::new(error).context("native upload transport terminated")
                }));
            }
        };
        match event {
            Event::Read(send) => {
                if local_error.is_some() {
                    let _ = send.send(Err(io::Error::other(
                        "native local upload source already failed",
                    )));
                    continue;
                }
                let remaining = length.exact.map(|length| length.saturating_sub(consumed));
                if complete || remaining == Some(0) {
                    complete = true;
                    let _ = send.send(Ok(None));
                    continue;
                }
                let width = remaining.map_or(CHUNK as u64, |n| n.min(CHUNK as u64));
                let mut buffer = vec![0; usize::try_from(width)?];
                let read = loop {
                    match source.read(&mut buffer) {
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        result => break result,
                    }
                };
                let result = match read {
                    Ok(0) if remaining.is_none() => {
                        complete = true;
                        Ok(None)
                    }
                    Ok(0) => Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated native upload",
                    )),
                    Ok(count) => {
                        consumed += count as u64;
                        complete = length.exact == Some(consumed);
                        buffer.truncate(count);
                        Ok(Some(Bytes::from(buffer)))
                    }
                    Err(error) => Err(error),
                };
                let result = result.map_err(|error| {
                    // The transport only needs a body failure. Retain the
                    // original io::Error (including OS errno and source chain)
                    // for the caller and its retry decision.
                    let body_error = io::Error::new(error.kind(), error.to_string());
                    local_error = Some(anyhow::Error::new(error).context(LocalUploadError));
                    body_error
                });
                let _ = send.send(result);
            }
            Event::Complete(result) => {
                return Ok(Attempt {
                    result: local_error.map_or(result, Err),
                    consumed,
                    complete,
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
    framed_deadline: Option<RequestDeadline>,
) -> Result<Attempt> {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    };
    let estimate = size
        .checked_add(header.len() as u64)
        .context("native upload length overflow")?;
    let length = BodyLength::new(estimate, framed_deadline.is_some());
    let (header, encoder) = if let Some(deadline) = framed_deadline {
        let (encoder, wire_header) = super::ingress::WireFrames::new(
            super::ingress::WireSource::File(Arc::clone(&file)),
            size,
            Some(deadline.std_deadline()),
        )?;
        let mut combined = Vec::with_capacity(header.len() + wire_header.len());
        combined.extend_from_slice(&header);
        combined.extend_from_slice(&wire_header);
        (Bytes::from(combined), Some(encoder))
    } else {
        (header, None)
    };
    let consumed = Arc::new(AtomicU64::new(0));
    let complete = Arc::new(AtomicBool::new(false));
    let local_error = Arc::new(Mutex::new(None));
    let count = Arc::clone(&consumed);
    let finished = Arc::clone(&complete);
    let errors = Arc::clone(&local_error);
    let stream = futures::stream::try_unfold(
        (Some(header), file, 0_u64, activity, encoder),
        move |(header, file, offset, mut activity, mut encoder)| {
            let count = Arc::clone(&count);
            let finished = Arc::clone(&finished);
            let errors = Arc::clone(&errors);
            async move {
                let (bytes, next) = if let Some(header) = header {
                    (header, offset)
                } else if offset < size {
                    let frame_result = async {
                        if let Some(wire) = encoder.take() {
                            let (frame, width, wire) = wire
                                .next_frame(())
                                .await?
                                .context("truncated framed CAS source")?;
                            encoder = Some(wire);
                            Ok((Bytes::from(frame), width))
                        } else {
                            let width = usize::try_from((size - offset).min(CHUNK as u64))?;
                            let (bytes, ()) = crate::build_runtime::read_file_at(
                                Arc::clone(&file),
                                offset,
                                width,
                                (),
                            )
                            .await?;
                            Ok::<_, anyhow::Error>((Bytes::from(bytes), width))
                        }
                    }
                    .await;
                    match frame_result {
                        Ok((bytes, width)) => (bytes, offset + width as u64),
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
                if next == size {
                    finished.store(true, Ordering::Relaxed);
                }
                if let Some(activity) = &mut activity {
                    activity.bytes(bytes.len() as u64);
                }
                Ok(Some((bytes, (None, file, next, activity, encoder))))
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
        complete: complete.load(Ordering::Relaxed),
    })
}

#[derive(Clone, Copy)]
struct UploadTarget<'a> {
    worker: crate::build_runtime::PeerId,
    routes: &'a sccache_peer_identity::RouteSet,
    path: &'a str,
}

impl<'a> UploadTarget<'a> {
    const fn tree(offer: &'a RoutedTreeOffer) -> Self {
        Self {
            worker: offer.worker,
            routes: &offer.routes,
            path: "/api/v1/distserver/tree_upload",
        }
    }

    const fn principal(self) -> (crate::build_runtime::PeerId, sccache_cluster_identity::Role) {
        (self.worker, sccache_cluster_identity::Role::Node)
    }

    fn routes(
        self,
        client: &NativeCacheClient,
        transfer: Transfer,
    ) -> Vec<crate::dist::cluster_routes::Route> {
        let (peer, role) = self.principal();
        client.routes.prime(peer, role, self.routes);
        client
            .routes
            .ordered_transfer(peer, role, self.routes, transfer)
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
    header_length: usize,
    logical_bytes: Option<u64>,
    started: Instant,
    local: Option<std::net::IpAddr>,
    evidence: Option<crate::dist::cluster_routes::interface::Evidence>,
}

impl NativeCacheClient {
    /// Compress and verify a newly supplied blob before uploading it.
    /// Immutable CAS file uploads and origin inputs instead stream directly.
    ///
    /// # Errors
    /// Returns an error on transport or verification failure.
    pub fn upload(
        &self,
        offer: &RoutedTreeOffer,
        blob: BlobRef,
        reader: impl Read + Send + 'static,
    ) -> Result<()> {
        #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
        if let Some((local, sender)) = self.local_worker(offer.worker)? {
            ensure!(
                offer.routes.valid() && offer.missing.contains(&blob),
                "invalid or undeclared tree upload"
            );
            return local.upload(
                offer,
                sender,
                blob,
                BlobEncoding::Raw,
                self.local_reader(reader)?,
            );
        }
        #[cfg(all(target_os = "linux", feature = "native-store"))]
        if self.garage.is_some() {
            ensure!(
                offer.routes.valid() && offer.missing.contains(&blob),
                "invalid or undeclared tree upload"
            );
            return self.send_reader(offer, blob, BlobEncoding::Raw, blob.size, reader);
        }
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

    /// Transfer an immutable CAS payload. Encoded files travel unchanged;
    /// raw files use bounded wire compression without changing storage.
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
            self.send_reader(offer, blob, encoding, size, file)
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
        self.send_reader(offer, blob, BlobEncoding::Raw, blob.size, reader)
    }

    #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
    fn local_reader<R: Read>(&self, reader: R) -> Result<LocalReader<R>> {
        Ok(LocalReader {
            reader,
            deadline: RequestDeadline::new(self.action_timeout(self.timeout)?)?,
            action: self.action.clone(),
        })
    }

    fn send_reader(
        &self,
        offer: &RoutedTreeOffer,
        blob: BlobRef,
        encoding: BlobEncoding,
        size: u64,
        mut reader: impl Read,
    ) -> Result<()> {
        #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
        if let Some((local, sender)) = self.local_worker(offer.worker)? {
            return local.upload(offer, sender, blob, encoding, self.local_reader(reader)?);
        }
        #[cfg(all(target_os = "linux", feature = "native-store"))]
        let garage_reference = if let Some(garage) = &self.garage {
            garage.put_transfer_encoded(offer.ticket, blob, encoding, &mut reader)?;
            true
        } else {
            false
        };
        #[cfg(not(all(target_os = "linux", feature = "native-store")))]
        let garage_reference = false;
        let size = if garage_reference { 0 } else { size };
        let target = UploadTarget::tree(offer);
        let (peer, role) = target.principal();
        let deadline = RequestDeadline::new(self.action_timeout(self.timeout)?)?;
        let header_for = |encoding: BlobEncoding| {
            UploadHeader {
                ticket: offer.ticket,
                blob,
                encoding: encoding as u8,
            }
            .to_wire()
        };
        let raw_header = if garage_reference {
            UploadHeader {
                ticket: offer.ticket,
                blob,
                encoding: UploadHeader::GARAGE,
            }
            .to_wire()
        } else {
            header_for(encoding)
        };
        let framed_header = (!garage_reference && encoding == BlobEncoding::Raw)
            .then(|| header_for(BlobEncoding::ZstdChunks));
        let estimated = size
            .checked_add(raw_header.len() as u64)
            .context("native upload length overflow")?;
        let mut last_error = None;
        let transfer = if framed_header.is_some() {
            Transfer::UploadCas(blob.size)
        } else {
            Transfer::UploadWire(estimated)
        };
        for address in target.routes(self, transfer) {
            let remaining = deadline.remaining()?;
            let local = self.routes.local_source(peer, role, address);
            let framed = framed_header.is_some() && !local_route(address, local);
            let header = framed_header
                .as_ref()
                .filter(|_| framed)
                .unwrap_or(&raw_header);
            let length = BodyLength::new(estimated, framed);
            let request = target.request(self, address)?.timeout(remaining);
            let started = Instant::now();
            let activity = |reader| {
                crate::dist::cluster_routes::interface::InterfaceTransfer::reader(
                    reader,
                    local,
                    Transfer::UploadWire(length.estimate),
                    address.source.map(|local| {
                        sccache_peer_identity::NetworkPath::new(local, address.address.ip())
                    }),
                )
            };
            let mut wire_reader;
            let mut empty = std::io::empty();
            let source: &mut dyn Read = if garage_reference {
                &mut empty
            } else if framed {
                wire_reader = WireReader::new(&mut reader, size)?;
                &mut wire_reader
            } else {
                &mut reader
            };
            let tracked = activity(Cursor::new(header).chain(source));
            let evidence = tracked.observer().evidence();
            let attempt = send(
                request,
                length,
                self.metadata_limit,
                tracked,
                self.action.clone(),
            )?;
            match self.record_upload_attempt(
                UploadObservation {
                    peer,
                    role,
                    address,
                    header_length: header.len(),
                    logical_bytes: (!garage_reference).then_some(blob.size),
                    started,
                    local,
                    evidence,
                },
                attempt,
            )? {
                std::ops::ControlFlow::Break(bytes) => {
                    if garage_reference {
                        let _: TreeUploadReply = sccache_binary_codec::decode(&bytes, 16)?;
                    }
                    return Ok(());
                }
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
            header_length,
            logical_bytes,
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
                // A replay can acknowledge a prior verified stage without
                // consuming this body. It is not a bandwidth observation.
                let fresh = if logical_bytes.is_some() {
                    let reply: TreeUploadReply = sccache_binary_codec::decode(&response.bytes, 16)?;
                    ensure!(
                        reply != TreeUploadReply::Staged || attempt.complete,
                        "native upload acknowledged an incomplete body"
                    );
                    reply == TreeUploadReply::Staged
                } else {
                    true
                };
                if attempt.complete && fresh {
                    let elapsed = started.elapsed();
                    self.routes.transferred(
                        peer,
                        role,
                        address,
                        Transfer::UploadWire(attempt.consumed),
                        elapsed,
                        response.path,
                    );
                    if let Some(logical) = logical_bytes {
                        let encoded = attempt.consumed.saturating_sub(header_length as u64);
                        self.routes.verified_upload(
                            peer,
                            address,
                            response.path,
                            logical,
                            encoded,
                            elapsed,
                        );
                    }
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
        #[cfg(all(target_os = "linux", feature = "dist-client", feature = "dist-server"))]
        if let Some((local, sender)) = self.local_worker(offer.worker)? {
            let local = local.clone();
            let offer = offer.clone();
            let mut reader = self.local_reader(file)?;
            return tokio::task::spawn_blocking(move || {
                reader.reader.rewind()?;
                local.upload(&offer, sender, blob, encoding, reader)
            })
            .await?;
        }
        #[cfg(target_os = "linux")]
        if self.garage.is_some() {
            let client = self.clone();
            let offer = offer.clone();
            return tokio::task::spawn_blocking(move || {
                let mut file = file;
                file.rewind()?;
                let size = file.metadata()?.len();
                client.send_reader(&offer, blob, encoding, size, file)
            })
            .await?;
        }
        let serialize = |encoding: BlobEncoding| {
            Bytes::copy_from_slice(
                &UploadHeader {
                    ticket: offer.ticket,
                    blob,
                    encoding: encoding as u8,
                }
                .to_wire(),
            )
        };
        let headers = FileHeaders {
            stored: serialize(encoding),
            framed: (encoding == BlobEncoding::Raw).then(|| serialize(BlobEncoding::ZstdChunks)),
        };
        self.send_file_body(
            UploadTarget::tree(offer),
            headers,
            file,
            (encoding == BlobEncoding::Raw).then_some(blob.size),
            Some(blob.size),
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
        let headers = FileHeaders {
            stored: Bytes::copy_from_slice(&source.to_wire()),
            framed: None,
        };
        self.send_file_body(
            UploadTarget {
                worker: target.0,
                routes: target.1,
                path,
            },
            headers,
            file,
            Some(source.size),
            None,
        )
        .await
    }

    #[cfg(all(unix, feature = "native-store"))]
    async fn send_file_body(
        &self,
        target: UploadTarget<'_>,
        headers: FileHeaders,
        file: File,
        expected_size: Option<u64>,
        logical_bytes: Option<u64>,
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
        let length = size
            .checked_add(headers.stored.len() as u64)
            .context("native upload length overflow")?;
        let (peer, role) = target.principal();
        let deadline = RequestDeadline::new(self.action_timeout(self.timeout)?)?;
        let mut last_error = None;
        let transfer = if headers.framed.is_some() {
            Transfer::UploadCas(size)
        } else {
            Transfer::UploadWire(length)
        };
        for address in target.routes(self, transfer) {
            let remaining = deadline.remaining()?;
            let request = target.request(self, address)?.timeout(remaining);
            let started = Instant::now();
            let local = self.routes.local_source(peer, role, address);
            let (header, framed) = headers.for_route(address, local);
            let activity = crate::dist::cluster_routes::interface::activity(
                local,
                Transfer::UploadWire(length),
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
                framed.then_some(deadline),
            )
            .await?;
            match self.record_upload_attempt(
                UploadObservation {
                    peer,
                    role,
                    address,
                    header_length: header.len(),
                    logical_bytes,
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

    #[cfg(all(unix, feature = "native-store"))]
    #[test]
    fn raw_file_encoding_is_selected_by_actual_route() -> Result<()> {
        use super::super::super::cluster_routes::Route;
        let headers = FileHeaders {
            stored: Bytes::from_static(b"raw"),
            framed: Some(Bytes::from_static(b"zstd")),
        };
        let local = "127.0.0.1:1234".parse()?;
        let remote = "192.0.2.1:1234".parse()?;
        assert_eq!(
            headers.for_route(Route::unbound(local), None),
            (Bytes::from_static(b"raw"), false)
        );
        assert_eq!(
            headers.for_route(Route::unbound(remote), None),
            (Bytes::from_static(b"zstd"), true)
        );
        assert_eq!(
            headers.for_route(Route::unbound(remote), Some(remote.ip())),
            (Bytes::from_static(b"raw"), false)
        );
        let encoded = FileHeaders {
            stored: Bytes::from_static(b"stored"),
            framed: None,
        };
        assert_eq!(
            encoded.for_route(Route::unbound(remote), None),
            (Bytes::from_static(b"stored"), false)
        );
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_upload_producers_are_not_clean_eof() -> Result<()> {
        use futures::StreamExt as _;
        for abandon_read in [false, true] {
            let (send, receive) = mpsc::channel();
            let producer = if abandon_read {
                Some(std::thread::spawn(move || {
                    let _ = receive.recv();
                }))
            } else {
                drop(receive);
                None
            };
            let mut stream = std::pin::pin!(demand_stream(send));
            let item = stream
                .next()
                .await
                .context("producer loss reported as EOF")?;
            if let Some(producer) = producer {
                producer.join().expect("upload producer panicked");
            }
            assert_eq!(
                item.expect_err("producer loss must be a body error").kind(),
                io::ErrorKind::BrokenPipe
            );
            assert!(stream.next().await.is_none());
        }
        Ok(())
    }

    #[test]
    fn caller_reader_wire_frames_match_the_native_codec() -> Result<()> {
        use std::io::{Seek, Write};
        let mut bytes = vec![0x42; 256 * 1024];
        // Nonuniform high entropy data exercises raw-frame selection as well.
        let mut state = 0x1234_5678_u32;
        for _ in 0..(256 * 1024 + 19) {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            bytes.push(state.to_le_bytes()[0]);
        }
        for source in [&[][..], &bytes[..1], bytes.as_slice()] {
            let mut reader = WireReader::new(source, source.len() as u64)?;
            let mut wire = Vec::new();
            let mut tiny = [0; 31];
            loop {
                let read = reader.read(&mut tiny)?;
                if read == 0 {
                    break;
                }
                wire.extend_from_slice(&tiny[..read]);
            }
            assert!(wire.starts_with(b"SC-CAS-ZSTD-0002"));
            let mut file = tempfile::tempfile()?;
            file.write_all(&wire)?;
            file.rewind()?;
            let mut decoded = Vec::new();
            crate::build_runtime::BlobReader::open(file, BlobEncoding::ZstdChunks)?
                .read_to_end(&mut decoded)?;
            assert_eq!(decoded, source);
        }
        let mut wire = Vec::new();
        assert!(
            WireReader::new(&b"short"[..], 6)?
                .read_to_end(&mut wire)
                .is_err()
        );
        assert!(
            WireReader::new(&b"longer"[..], 5)?
                .read_to_end(&mut wire)
                .is_err()
        );
        Ok(())
    }

    #[cfg(all(unix, feature = "native-store"))]
    #[tokio::test]
    async fn immutable_raw_upload_uses_bounded_zstd_frames() -> Result<()> {
        use std::{
            io::{Seek, Write},
            sync::Arc,
        };
        use tokio::io::AsyncWriteExt;
        // Real HTTP/1.1 chunked transfer, no content-length precomputation.
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let bytes = vec![0x6a; 512 * 1024 + 19];
        let mut file = tempfile::tempfile()?;
        file.write_all(&bytes)?;
        file.rewind()?;
        let size = bytes.len() as u64;
        let expected = bytes.clone();
        let receiver = tokio::spawn(async move {
            use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
            let (mut socket, _) = listener.accept().await?;
            let mut reader = BufReader::new(&mut socket);
            let mut headers = String::new();
            loop {
                let mut line = String::new();
                ensure!(reader.read_line(&mut line).await? > 0, "missing headers");
                if line == "\r\n" {
                    break;
                }
                headers.push_str(&line);
            }
            let headers = headers.to_ascii_lowercase();
            assert!(headers.contains("transfer-encoding: chunked"));
            assert!(!headers.contains("content-length:"));
            let mut body = Vec::new();
            loop {
                let mut line = String::new();
                ensure!(
                    reader.read_line(&mut line).await? > 0,
                    "missing chunk length"
                );
                let n = usize::from_str_radix(line.trim(), 16)?;
                if n == 0 {
                    let mut trailer = String::new();
                    reader.read_line(&mut trailer).await?;
                    break;
                }
                let begin = body.len();
                body.resize(begin + n, 0);
                reader.read_exact(&mut body[begin..]).await?;
                let mut delimiter = [0; 2];
                reader.read_exact(&mut delimiter).await?;
                assert_eq!(delimiter, *b"\r\n");
            }
            assert!(body.len() < expected.len() / 10);
            assert!(body.starts_with(b"metadata"));
            let mut file = tempfile::tempfile()?;
            file.write_all(&body[8..])?;
            file.rewind()?;
            let mut decoded = Vec::new();
            crate::build_runtime::BlobReader::open(file, BlobEncoding::ZstdChunks)?
                .read_to_end(&mut decoded)?;
            assert_eq!(decoded, expected);
            drop(reader);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .await?;
            Ok::<_, anyhow::Error>(body.len())
        });
        let request = wreq::Client::builder()
            .no_proxy()
            .build()?
            .post(format!("http://{address}/upload"))
            .timeout(std::time::Duration::from_secs(5));
        let attempt = send_file(
            request,
            Bytes::from_static(b"metadata"),
            Arc::new(file),
            size,
            1024,
            None,
            Some(RequestDeadline::new(std::time::Duration::from_secs(5))?),
        )
        .await?;
        assert_eq!(attempt.result?.bytes, b"OK");
        assert!(attempt.complete);
        assert_eq!(attempt.consumed, receiver.await?? as u64);
        Ok(())
    }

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
                Some("501 Not Implemented"),
                Some("505 HTTP Version Not Supported"),
                Some("500 Internal Server Error"),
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
        for expected in [
            http::StatusCode::NOT_IMPLEMENTED,
            http::StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            http::StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let before = count.load(Ordering::Relaxed);
            let error =
                super::super::retry_publication(Instant::now() + Duration::from_secs(3), attempt)
                    .await
                    .expect_err("deterministic service rejection must not replay");
            assert_eq!(
                error
                    .downcast_ref::<wreq::Error>()
                    .and_then(wreq::Error::status),
                Some(expected)
            );
            assert_eq!(count.load(Ordering::Relaxed), before + 1);
        }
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

    #[tokio::test(start_paused = true)]
    async fn admission_does_not_replay_a_busy_error_attributed_to_local_io() {
        use crate::build_runtime::{BlobDestinationError, NativeServiceBusy};
        let mut attempts = 0;
        let error = super::super::retry_busy(std::time::Duration::from_secs(2), || {
            attempts += 1;
            std::future::ready(Err::<(), _>(
                anyhow::Error::new(NativeServiceBusy).context(BlobDestinationError),
            ))
        })
        .await
        .expect_err("local destination error must be terminal");
        assert_eq!(attempts, 1);
        assert!(error.is::<BlobDestinationError>());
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

    #[cfg(target_os = "linux")]
    #[test]
    fn synchronous_upload_preserves_original_source_error_without_replay() -> Result<()> {
        struct BrokenSource(usize);
        impl Read for BrokenSource {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                Err(io::Error::from_raw_os_error(libc::EPIPE))
            }
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
            let _ = io::copy(&mut stream, &mut io::sink());
            Ok::<_, io::Error>(())
        });
        let request = wreq::Client::builder()
            .no_proxy()
            .build()?
            .post(format!("http://{address}/upload"))
            .timeout(std::time::Duration::from_secs(2));
        let mut source = BrokenSource(0);
        let error = send(request, BodyLength::new(1, false), 1024, &mut source, None)
            .and_then(|attempt| attempt.result.map(|_| ()))
            .expect_err("broken source must fail upload");
        server.join().expect("upload listener panicked")?;
        assert_eq!(source.0, 1);
        assert!(error.is::<LocalUploadError>());
        assert_eq!(
            error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(libc::EPIPE)
        );
        assert!(!super::super::retryable_transport_error(&error));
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
        let attempt = send(
            request,
            BodyLength::new(bytes.len() as u64, false),
            1024,
            &mut bytes,
            None,
        )?;
        assert!(attempt.result.is_err());
        assert_eq!(attempt.consumed, 0);
        assert_eq!(bytes, b"unconsumed bytes");
        Ok(())
    }
}
