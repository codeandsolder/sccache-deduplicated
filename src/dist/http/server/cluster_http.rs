//! Native mTLS adapter for the synchronous compiler/CAS handlers. Request
//! bodies remain streaming; TLS-authenticated identity is not an HTTP header.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs::File,
    future::Future,
    io,
    net::{SocketAddr, TcpListener},
    sync::{Arc, OnceLock, RwLock},
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::{Body, HttpBody as _},
    extract::rejection::PathRejection,
    extract::{Extension, Path, State},
    handler::Handler,
    response::{IntoResponse, Response},
    routing::{MethodFilter, MethodRouter, on},
};
use bytes::Bytes;
use futures::{StreamExt, stream};
use http::StatusCode;
use sccache_cluster_identity::{
    AuthenticatedPeer, ClusterListener, PeerId, Role, SchedulerEnrollment,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{
    build_runtime::TransferMeter,
    dist::cluster_routes::{Transfer, interface},
    dist::native::ingress::{WireFrames, WireSource},
    errors::{Context, Result},
};

use super::super::transport::{BoundedReadError, PeerServiceTiming};

enum RequestBody {
    Network(Body),
    Buffered(std::result::Result<Vec<u8>, BoundedReadError>),
}

/// The authenticated request, with either asynchronous metadata extraction
/// or a synchronous bridge for filesystem/codec consumers.
pub(super) struct Request {
    parts: http::request::Parts,
    id: PeerId,
    role: Role,
    remote_addr: SocketAddr,
    path: sccache_cluster_identity::NetworkPath,
    body: RefCell<Option<RequestBody>>,
    admission: Arc<OwnedSemaphorePermit>,
    body_deadline: tokio::time::Instant,
}

impl Request {
    fn new(
        peer: AuthenticatedPeer,
        request: axum::extract::Request,
        admission: Arc<OwnedSemaphorePermit>,
        class: AdmissionClass,
    ) -> Self {
        let (parts, body) = request.into_parts();
        Self {
            parts,
            id: peer.id(),
            role: peer.role(),
            remote_addr: peer.remote_addr(),
            path: peer.path(),
            body: RefCell::new(Some(RequestBody::Network(body))),
            admission,
            body_deadline: tokio::time::Instant::now() + class.metadata_body_timeout(),
        }
    }

    pub(super) fn file_body(
        &self,
        file: File,
        length: u64,
        meter: Option<TransferMeter>,
    ) -> Response {
        file_body(file, length, meter, Arc::clone(&self.admission))
    }

    pub(super) fn compressed_file_body(
        &self,
        file: File,
        length: u64,
        meter: Option<TransferMeter>,
    ) -> Result<Response> {
        self.compressed_source_body(WireSource::File(Arc::new(file)), length, meter)
    }

    pub(super) fn compressed_logical_body(
        &self,
        reader: Box<dyn io::Read + Send>,
        length: u64,
        meter: Option<TransferMeter>,
    ) -> Result<Response> {
        self.compressed_source_body(WireSource::Logical(reader), length, meter)
    }

    fn compressed_source_body(
        &self,
        source: WireSource,
        length: u64,
        meter: Option<TransferMeter>,
    ) -> Result<Response> {
        let (encoder, header) = WireFrames::new(source, length, None)?;
        let body = compressed_reader_body(encoder, header, meter, Arc::clone(&self.admission));
        let mut response = (
            [(http::header::CONTENT_TYPE, "application/octet-stream")],
            body,
        )
            .into_response();
        response
            .headers_mut()
            .insert("X-Sccache-Body-Estimate", http::HeaderValue::from(length));
        Ok(response)
    }

    pub(super) fn method(&self) -> &str {
        self.parts.method.as_str()
    }
    pub(super) fn url(&self) -> &str {
        self.parts.uri.path()
    }
    pub(super) fn header(&self, name: &str) -> Option<&str> {
        self.parts.headers.get(name)?.to_str().ok()
    }
    fn body_length(&self) -> u64 {
        self.header("Content-Length")
            .or_else(|| self.header("X-Sccache-Body-Estimate"))
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0)
    }

    pub(super) fn body_stream(
        &mut self,
    ) -> Option<impl futures::Stream<Item = io::Result<Bytes>> + Send + use<>> {
        let body = match self.body.get_mut().take()? {
            RequestBody::Network(body) => body,
            RequestBody::Buffered(Ok(bytes)) => Body::from(bytes),
            RequestBody::Buffered(Err(_)) => return None,
        };
        let mut activity = interface::activity(
            Some(self.path.local),
            Transfer::DownloadWire(self.body_length()),
            Some(self.path),
        );
        Some(idle_bounded_body(body).map(move |chunk| {
            if let (Ok(bytes), Some(activity)) = (&chunk, &mut activity) {
                activity.bytes(bytes.len() as u64);
            }
            chunk
        }))
    }

    pub(super) async fn read_bounded(
        &mut self,
        limit: usize,
    ) -> std::result::Result<Vec<u8>, super::super::transport::BoundedReadError> {
        use futures::TryStreamExt;
        let stream = self
            .body_stream()
            .ok_or(BoundedReadError::AlreadyExtracted)?;
        tokio::time::timeout_at(
            self.body_deadline,
            sccache_bounded_io::collect(stream.map_err(BoundedReadError::Io), limit, || {
                BoundedReadError::TooLarge
            }),
        )
        .await
        .map_err(|_| {
            BoundedReadError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "distributed metadata body deadline expired",
            ))
        })?
    }
    // Buffer only explicitly bounded metadata before dispatching its
    // synchronous parser/database work. Preserve the body error so the
    // route's existing authorization and error mapping remain authoritative.
    async fn buffer_body(&mut self, limit: usize) {
        let body = self.read_bounded(limit).await;
        *self.body.get_mut() = Some(RequestBody::Buffered(body));
    }

    pub(super) fn read_buffered(
        &self,
        limit: usize,
    ) -> std::result::Result<Vec<u8>, BoundedReadError> {
        match self.body.borrow_mut().take() {
            Some(RequestBody::Buffered(body)) => {
                let body = body?;
                if body.len() > limit {
                    return Err(BoundedReadError::TooLarge);
                }
                Ok(body)
            }
            _ => Err(BoundedReadError::AlreadyExtracted),
        }
    }

    pub(super) const fn id(&self) -> PeerId {
        self.id
    }
    pub(super) const fn role(&self) -> Role {
        self.role
    }
    pub(super) const fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }
    pub(super) const fn path(&self) -> sccache_cluster_identity::NetworkPath {
        self.path
    }
    #[cfg(test)]
    pub(super) fn fake_http_from(
        address: SocketAddr,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Self {
        let mut builder = http::Request::builder().method(method).uri(url);
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        let (parts, ()) = builder.body(()).expect("test HTTP request").into_parts();
        Self {
            parts,
            id: PeerId::from_digest([1; 32]),
            role: Role::Node,
            remote_addr: address,
            path: sccache_cluster_identity::NetworkPath::new(address.ip(), address.ip()),
            body: RefCell::new(Some(RequestBody::Buffered(Ok(body)))),
            admission: AdmissionPools::new(1)
                .acquire(AdmissionClass::Bulk)
                .expect("test admission"),
            body_deadline: tokio::time::Instant::now()
                + sccache_timing::timeouts().http_metadata_body(),
        }
    }
}

// Streaming artifacts may make progress for arbitrarily many idle intervals.
// Bounded metadata has a separate absolute deadline measured from admission.

fn idle_bounded_body(body: Body) -> impl futures::Stream<Item = io::Result<Bytes>> + Send {
    stream::unfold(Some(body.into_data_stream()), |state| async move {
        let mut data = state?;
        match tokio::time::timeout(sccache_timing::timeouts().http_body_idle(), data.next()).await {
            Ok(Some(Ok(bytes))) => Some((Ok(bytes), Some(data))),
            Ok(Some(Err(error))) => Some((Err(io::Error::other(error)), None)),
            Ok(None) => None,
            Err(_) => Some((
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "distributed request body idle",
                )),
                None,
            )),
        }
    })
}

// Blocking filesystem/compilation operations retain admission even if the HTTP
// caller cancels. TLS and HTTP parsing stay on the asynchronous runtime.
async fn blocking_reply(
    permit: Arc<OwnedSemaphorePermit>,
    operation: impl FnOnce() -> Response + Send + 'static,
) -> Response {
    joined_reply(
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            operation()
        })
        .await,
    )
}

fn joined_reply(result: std::result::Result<Response, tokio::task::JoinError>) -> Response {
    match result {
        Ok(response) => response,
        Err(error) => {
            warn!("distributed HTTP handler terminated: {error}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "distributed HTTP handler terminated",
            )
                .into_response()
        }
    }
}

/// Independent bounded lanes: bulk bodies and remote assignment cannot
/// consume the permits reserved for lease/state transitions or metadata.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AdmissionClass {
    Control,
    Metadata,
    Dispatch,
    Watch,
    Bulk,
}

impl AdmissionClass {
    fn metadata_body_timeout(self) -> Duration {
        match self {
            Self::Control => sccache_timing::timeouts().http_control_body(),
            Self::Metadata | Self::Dispatch | Self::Watch | Self::Bulk => {
                sccache_timing::timeouts().http_metadata_body()
            }
        }
    }
}

struct AdmissionPools {
    control: Arc<Semaphore>,
    metadata: Arc<Semaphore>,
    dispatch: Arc<Semaphore>,
    watch: Arc<Semaphore>,
    bulk: Arc<Semaphore>,
}

impl AdmissionPools {
    #[cfg(feature = "direct-metrics")]
    fn register_metrics(
        &self,
        kind: ListenerKind,
        threads: usize,
    ) -> Option<crate::telemetry::Registration> {
        use crate::telemetry::{AdmissionLane, register_admission};
        register_admission(
            kind.metrics_role(),
            [
                ("control", &self.control),
                ("metadata", &self.metadata),
                ("dispatch", &self.dispatch),
                ("watch", &self.watch),
                ("bulk", &self.bulk),
            ]
            .map(|(class, permits)| AdmissionLane {
                class,
                capacity: threads,
                permits: Arc::clone(permits),
            }),
        )
    }

    fn new(bulk: usize) -> Self {
        Self {
            control: Arc::new(Semaphore::new(bulk)),
            metadata: Arc::new(Semaphore::new(bulk)),
            dispatch: Arc::new(Semaphore::new(bulk)),
            watch: Arc::new(Semaphore::new(bulk)),
            bulk: Arc::new(Semaphore::new(bulk)),
        }
    }

    const fn total_capacity(bulk: usize) -> usize {
        bulk.saturating_mul(5)
    }

    // Called after the listener and every connection have been stopped.
    // Detached admitted async/blocking operations may still own permits.
    // Wait for their completion before dropping the service's final owner.
    async fn drain(&self, width: usize) -> Result<()> {
        let width = u32::try_from(width).context("HTTP admission capacity exceeds u32")?;
        for pool in [
            &self.control,
            &self.metadata,
            &self.dispatch,
            &self.watch,
            &self.bulk,
        ] {
            drop(pool.acquire_many(width).await?);
        }
        Ok(())
    }

    fn acquire(&self, class: AdmissionClass) -> Option<Arc<OwnedSemaphorePermit>> {
        let pool = match class {
            AdmissionClass::Control => &self.control,
            AdmissionClass::Metadata => &self.metadata,
            AdmissionClass::Dispatch => &self.dispatch,
            AdmissionClass::Watch => &self.watch,
            AdmissionClass::Bulk => &self.bulk,
        };
        Arc::clone(pool).try_acquire_owned().ok().map(Arc::new)
    }
}

// Axum's GET routes implicitly admit HEAD. Native operations are admitted
// only for the method declared by the protocol, including stateful GETs.
fn explicit_method<S, F, T>(method: MethodFilter, handler: F) -> MethodRouter<Arc<S>>
where
    S: Send + Sync + 'static,
    F: Handler<T, Arc<S>>,
    T: 'static,
{
    let router = on(method, handler);
    if method == MethodFilter::GET {
        router.head(|| std::future::ready(StatusCode::NOT_FOUND))
    } else {
        router
    }
}

pub(super) fn route<S, F>(
    method: MethodFilter,
    class: AdmissionClass,
    body_limit: impl Fn(&S) -> Option<usize> + Copy + Send + Sync + 'static,
    handler: F,
) -> MethodRouter<Arc<S>>
where
    S: Send + Sync + 'static,
    F: Fn(&S, &Request) -> Response + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    explicit_method(
        method,
        move |State(state): State<Arc<S>>,
              Extension(peer): Extension<AuthenticatedPeer>,
              Extension(pools): Extension<Arc<AdmissionPools>>,
              request: axum::extract::Request| {
            let handler = Arc::clone(&handler);
            async move {
                let limit = body_limit(&state);
                admit(pools, class, peer, request, limit, move |request| {
                    handler(&state, &request)
                })
                .await
            }
        },
    )
}

/// An admitted operation that can await transport directly. Its task retains
/// admission and finishes state transitions even if the HTTP caller disconnects.
pub(super) fn async_route<S, F, Fut>(
    method: MethodFilter,
    class: AdmissionClass,
    handler: F,
) -> MethodRouter<Arc<S>>
where
    S: Send + Sync + 'static,
    F: Fn(Arc<S>, Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    let handler = Arc::new(handler);
    explicit_method(
        method,
        move |State(state): State<Arc<S>>,
              Extension(peer): Extension<AuthenticatedPeer>,
              Extension(pools): Extension<Arc<AdmissionPools>>,
              request: axum::extract::Request| {
            let handler = Arc::clone(&handler);
            async move {
                let Some(permit) = pools.acquire(class) else {
                    return busy_response();
                };
                // Observation has no mandatory completion transition. A
                // disconnected watcher must release its lane immediately.
                if class == AdmissionClass::Watch {
                    let response = handler(
                        state,
                        Request::new(peer, request, Arc::clone(&permit), class),
                    )
                    .await;
                    return track_response(peer, permit, response);
                }
                let task_permit = Arc::clone(&permit);
                let operation = tokio::spawn(async move {
                    let request = Request::new(peer, request, Arc::clone(&task_permit), class);
                    let _permit = task_permit;
                    handler(state, request).await
                });

                let response = joined_reply(operation.await);
                track_response(peer, permit, response)
            }
        },
    )
}

pub(super) fn path_route<S, P, F>(
    method: MethodFilter,
    classify: impl Fn(&P) -> AdmissionClass + Copy + Send + Sync + 'static,
    body_limit: impl Fn(&S, &P) -> Option<usize> + Copy + Send + Sync + 'static,
    handler: F,
) -> MethodRouter<Arc<S>>
where
    S: Send + Sync + 'static,
    P: serde::de::DeserializeOwned + Send + 'static,
    F: Fn(&S, &Request, P) -> Response + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    explicit_method(
        method,
        move |State(state): State<Arc<S>>,
              Extension(peer): Extension<AuthenticatedPeer>,
              Extension(pools): Extension<Arc<AdmissionPools>>,
              path: std::result::Result<Path<P>, PathRejection>,
              request: axum::extract::Request| {
            let handler = Arc::clone(&handler);
            async move {
                match path {
                    Ok(Path(path)) => {
                        let class = classify(&path);
                        let limit = body_limit(&state, &path);
                        admit(pools, class, peer, request, limit, move |request| {
                            handler(&state, &request, path)
                        })
                        .await
                    }
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                }
            }
        },
    )
}

pub(super) fn routes<S: Send + Sync + 'static>(router: Router<Arc<S>>, state: S) -> Router {
    router
        .method_not_allowed_fallback(|| std::future::ready(StatusCode::NOT_FOUND))
        .with_state(Arc::new(state))
}

/// Read one chunk per downstream poll. A slow peer holds the reader, not a
/// blocking-pool thread; cancellation can leave at most one read in flight.
const RESPONSE_CHUNK: usize = 128 * 1024;

fn reader_body(
    file: File,
    length: u64,
    meter: Option<TransferMeter>,
    permit: Arc<OwnedSemaphorePermit>,
) -> Body {
    Body::from_stream(stream::try_unfold(
        (Arc::new(file), 0_u64, meter, permit),
        move |(file, offset, mut meter, permit)| async move {
            let count = usize::try_from(length - offset)
                .unwrap_or(usize::MAX)
                .min(RESPONSE_CHUNK);
            if count == 0 {
                if let Some(meter) = &mut meter {
                    meter.eof();
                }
                return Ok(None);
            }
            let (bytes, permit) =
                crate::build_runtime::read_file_at(Arc::clone(&file), offset, count, permit)
                    .await?;
            if let Some(meter) = &mut meter {
                meter.observe(count as u64);
            }
            Ok::<_, anyhow::Error>(Some((
                Bytes::from(bytes),
                (file, offset + count as u64, meter, permit),
            )))
        },
    ))
}

/// Emit the final header immediately and drain the bounded shared read-ahead
/// window in blob order. Slow receivers retain credits, never codec threads.
fn compressed_reader_body(
    encoder: WireFrames,
    header: [u8; 32],
    meter: Option<TransferMeter>,
    permit: Arc<OwnedSemaphorePermit>,
) -> Body {
    Body::from_stream(stream::try_unfold(
        (
            encoder,
            meter,
            permit,
            Some(Bytes::copy_from_slice(&header)),
        ),
        |(encoder, mut meter, permit, pending)| async move {
            if let Some(chunk) = pending {
                if let Some(meter) = &mut meter {
                    meter.observe(chunk.len() as u64);
                }
                return Ok(Some((chunk, (encoder, meter, permit, None))));
            }
            let Some((frame, _, encoder)) = encoder.next_frame(Arc::clone(&permit)).await? else {
                if let Some(meter) = &mut meter {
                    meter.eof();
                }
                return Ok(None);
            };
            let [header, payload] = frame.into_chunks();
            if let Some(meter) = &mut meter {
                meter.observe(header.len() as u64);
            }
            Ok::<_, anyhow::Error>(Some((header, (encoder, meter, permit, Some(payload)))))
        },
    ))
}

pub(super) fn binary(data: Vec<u8>) -> Response {
    (
        [(http::header::CONTENT_TYPE, "application/octet-stream")],
        data,
    )
        .into_response()
}

fn file_body(
    file: File,
    length: u64,
    meter: Option<TransferMeter>,
    permit: Arc<OwnedSemaphorePermit>,
) -> Response {
    (
        [
            (
                http::header::CONTENT_TYPE,
                "application/octet-stream".to_owned(),
            ),
            (http::header::CONTENT_LENGTH, length.to_string()),
        ],
        reader_body(file, length, meter, permit),
    )
        .into_response()
}

fn busy_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "distributed HTTP pool busy",
    )
        .into_response()
}

#[expect(
    clippy::significant_drop_tightening,
    reason = "the buffered request is moved into the blocking operation with its admission guard"
)]
async fn admit(
    pools: Arc<AdmissionPools>,
    class: AdmissionClass,
    peer: AuthenticatedPeer,
    request: axum::extract::Request,
    body_limit: Option<usize>,
    operation: impl FnOnce(Request) -> Response + Send + 'static,
) -> Response {
    let Some(permit) = pools.acquire(class) else {
        return busy_response();
    };
    let body_started =
        (request.uri().path() == super::super::paths::WORKER_BLOB).then(Instant::now);
    let mut request = Request::new(peer, request, Arc::clone(&permit), class);
    if let Some(limit) = body_limit {
        request.buffer_body(limit).await;
    }
    let timing = body_started.map(|started| (started.elapsed(), Instant::now()));
    let response = blocking_reply(Arc::clone(&permit), move || {
        let entered = timing.map(|(body, queued)| (body, queued.elapsed(), Instant::now()));
        let mut response = operation(request);
        if let Some((body, queue, handler)) = entered {
            use crate::latency_trace::nanos;
            PeerServiceTiming {
                body: nanos(body),
                queue: nanos(queue),
                handler: nanos(handler.elapsed()),
            }
            .write(response.headers_mut());
        }
        response
    })
    .await;
    track_response(peer, permit, response)
}

fn track_response(
    peer: AuthenticatedPeer,
    permit: Arc<OwnedSemaphorePermit>,
    response: Response,
) -> Response {
    let (mut parts, body) = response.into_parts();
    let length = parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .or_else(|| body.size_hint().exact());
    if let Some(length) = length
        && !parts.status.is_informational()
        && parts.status != StatusCode::NO_CONTENT
        && parts.status != StatusCode::NOT_MODIFIED
        && !parts.headers.contains_key(http::header::CONTENT_LENGTH)
        && let Ok(value) = http::HeaderValue::from_str(&length.to_string())
    {
        parts.headers.insert(http::header::CONTENT_LENGTH, value);
    }
    let estimate = length
        .or_else(|| {
            parts
                .headers
                .get("X-Sccache-Body-Estimate")?
                .to_str()
                .ok()?
                .parse()
                .ok()
        })
        .unwrap_or_default();
    let activity = interface::activity(
        Some(peer.path().local),
        Transfer::UploadWire(estimate),
        Some(peer.path()),
    );
    // Keep the request slot until the response is drained or cancelled.
    let response_state = (body.into_data_stream(), activity, permit);
    let stream = stream::unfold(
        response_state,
        |(mut body, mut activity, permit)| async move {
            body.next().await.map(|chunk| {
                if let Ok(bytes) = &chunk
                    && let Some(activity) = &mut activity
                {
                    activity.bytes(bytes.len() as u64);
                }
                (chunk, (body, activity, permit))
            })
        },
    );
    Response::from_parts(parts, Body::from_stream(stream))
}

/// Revocation knowledge is owned by all live scheduler subscriptions.
/// Permanent tombstones survive reconnects; authorization fails closed
/// only when no authenticated subscription remains.
#[derive(Default)]
pub(super) struct Revocations(RwLock<RevocationState>);

#[derive(Default)]
struct RevocationState {
    active: BTreeMap<[u8; 16], tokio_util::sync::CancellationToken>,
    revoked: BTreeSet<PeerId>,
}

impl Revocations {
    pub(super) fn update(
        &self,
        connection: [u8; 16],
        lifetime: &tokio_util::sync::CancellationToken,
        revoked: Vec<PeerId>,
    ) {
        if let Ok(mut current) = self.0.write() {
            current.active.retain(|_, token| !token.is_cancelled());
            current.revoked.extend(revoked);
            if !lifetime.is_cancelled() {
                current.active.insert(connection, lifetime.clone());
            }
        }
    }

    // The local worker can preserve the precise fail-closed reason without
    // publishing credentials, peer identities, or a second authorization log.
    pub(super) fn denial(&self, peer: PeerId) -> Option<&'static str> {
        let Ok(current) = self.0.read() else {
            return Some("local worker revocation state unavailable");
        };
        if current.revoked.contains(&peer) {
            Some("local worker requester explicitly revoked")
        } else if current.active.values().any(|token| !token.is_cancelled()) {
            None
        } else {
            Some("local worker has no live authenticated scheduler revocation subscription")
        }
    }

    pub(super) fn permits(&self, peer: PeerId) -> bool {
        self.denial(peer).is_none()
    }
}

#[derive(Clone)]
pub(super) enum ListenerRole {
    Scheduler(Arc<SchedulerEnrollment>),
    Worker {
        scheduler: PeerId,
        revocations: Arc<Revocations>,
    },
}

/// Explicitly configure the address-family behavior; do not depend on
/// the host's `IPV6_V6ONLY` default. An IPv4-only kernel can still serve
/// the configured reliable IPv4 endpoint when no explicit bind is set.
pub(super) fn bind_socket(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(!address.ip().is_unspecified())?;
    }
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

pub(super) fn bind_data_socket(
    primary: SocketAddr,
    explicit: Option<SocketAddr>,
) -> Result<TcpListener> {
    let address = explicit.unwrap_or_else(|| crate::dist::cluster::wildcard(primary));
    match bind_socket(address) {
        Err(error)
            if explicit.is_none()
                && primary.is_ipv4()
                && address.is_ipv6()
                && (error.kind() == io::ErrorKind::Unsupported
                    || error.kind() == io::ErrorKind::AddrNotAvailable
                    || error.raw_os_error() == Some(libc::EAFNOSUPPORT)
                    || error.raw_os_error() == Some(libc::EPROTONOSUPPORT)) =>
        {
            bind_socket(SocketAddr::new(
                std::net::Ipv4Addr::UNSPECIFIED.into(),
                primary.port(),
            ))
            .context("bind IPv4-only distributed listener")
        }
        result => result.context("bind distributed HTTPS listener"),
    }
}

// Connection budgets count idle sockets, not admitted application work.
// Reserve half the process descriptor budget for outgoing RPCs, CAS files,
// compilers, listeners, logs and other non-accepted descriptors.
const LISTENER_CONNECTION_LIMIT: usize = 65_536;
const PROCESS_FD_TARGET: u64 = 262_144;

fn connection_capacity(soft_limit: u64) -> usize {
    usize::try_from((soft_limit / 2).min(PROCESS_FD_TARGET / 2)).unwrap_or(usize::MAX)
}

fn process_connections() -> Arc<Semaphore> {
    static CONNECTIONS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    Arc::clone(CONNECTIONS.get_or_init(|| {
        use rustix::process::{Resource, getrlimit, setrlimit};
        let mut limit = getrlimit(Resource::Nofile);
        let target = limit.maximum.unwrap_or(PROCESS_FD_TARGET).min(PROCESS_FD_TARGET);
        if limit.current.is_some_and(|current| current < target) {
            let requested = rustix::process::Rlimit {
                current: Some(target),
                maximum: limit.maximum,
            };
            if let Err(error) = setrlimit(Resource::Nofile, requested) {
                warn!("cannot raise distributed server FD limit: {error}");
            }
            limit = getrlimit(Resource::Nofile);
        }
        let soft = limit.current.unwrap_or(PROCESS_FD_TARGET);
        let capacity = connection_capacity(soft);
        info!("distributed socket admission: {capacity} process-wide, {LISTENER_CONNECTION_LIMIT} per listener (FD soft limit {soft})");
        Arc::new(Semaphore::new(capacity))
    }))
}

/// Bind the listener before starting any dependent background services.
#[derive(Clone, Copy)]
pub(super) enum ListenerKind {
    SchedulerControl,
    SchedulerNative,
    Worker,
}

#[cfg(feature = "direct-metrics")]
impl ListenerKind {
    const fn metrics_role(self) -> crate::telemetry::RuntimeRole {
        use crate::telemetry::RuntimeRole;
        match self {
            Self::SchedulerControl => RuntimeRole::SchedulerControl,
            Self::SchedulerNative => RuntimeRole::SchedulerNative,
            Self::Worker => RuntimeRole::Worker,
        }
    }
}

pub(super) struct Listener {
    socket: TcpListener,
    tls: Arc<ClusterListener>,
    role: ListenerRole,
    threads: usize,
    router: Router,
}

impl Listener {
    #[cfg(test)]
    pub(super) fn bind(
        address: SocketAddr,
        tls: Arc<ClusterListener>,
        role: ListenerRole,
        threads: usize,
        router: Router,
    ) -> Result<Self> {
        Self::from_socket(bind_socket(address)?, tls, role, threads, router)
    }

    pub(super) fn from_socket(
        socket: TcpListener,
        tls: Arc<ClusterListener>,
        role: ListenerRole,
        threads: usize,
        router: Router,
    ) -> Result<Self> {
        anyhow::ensure!(threads > 0, "HTTP handler pool must not be empty");
        Ok(Self {
            socket,
            tls,
            role,
            threads,
            router,
        })
    }

    pub(super) fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    #[cfg(test)]
    pub(super) fn run_until(self, stop: tokio::sync::oneshot::Receiver<()>) -> Result<()> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(self.blocking_threads())
            .enable_all()
            .build()?;
        runtime.block_on(self.run_async(
            async {
                let _ = stop.await;
            },
            None,
        ))
    }

    pub(super) fn run(self, kind: ListenerKind) -> Result<()> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(crate::util::num_cpus())
            .max_blocking_threads(self.blocking_threads())
            .enable_all()
            .build()?;
        #[cfg(feature = "direct-metrics")]
        let _runtime_metrics =
            crate::telemetry::register_runtime(kind.metrics_role(), runtime.handle());
        // The control listener owns the sole scheduler publisher, which also
        // observes the independently registered native cache reactor.
        #[cfg(feature = "direct-metrics")]
        let _metrics_task = if matches!(kind, ListenerKind::SchedulerControl) {
            crate::telemetry::spawn_runtime_only(runtime.handle())
        } else {
            None
        };
        runtime.block_on(self.run_async(std::future::pending(), Some(kind)))
    }

    pub(super) fn blocking_threads(&self) -> usize {
        Self::required_blocking_threads(self.threads)
    }

    pub(super) fn required_blocking_threads(threads: usize) -> usize {
        AdmissionPools::total_capacity(threads)
            .saturating_mul(2)
            .max(8)
    }

    pub(super) async fn run_async(
        self,
        shutdown: impl Future<Output = ()>,
        kind: Option<ListenerKind>,
    ) -> Result<()> {
        crate::build_runtime::initialize_async_disk()?;
        let Self {
            socket,
            tls,
            role,
            threads,
            router,
        } = self;
        let socket = tokio::net::TcpListener::from_std(socket)?;
        let connections = Arc::new(Semaphore::new(LISTENER_CONNECTION_LIMIT));
        let process_connections = process_connections();
        let pools = Arc::new(AdmissionPools::new(threads));
        #[cfg(feature = "direct-metrics")]
        let _admission_metrics = kind.and_then(|kind| pools.register_metrics(kind, threads));
        #[cfg(not(feature = "direct-metrics"))]
        let _ = kind;
        let router = router.layer(Extension(Arc::clone(&pools)));
        let router = match role {
            ListenerRole::Scheduler(enrollment) => tls.scheduler_router(enrollment, router)?,
            ListenerRole::Worker {
                scheduler,
                revocations,
            } => tls.worker_router(
                move |peer| match peer.role() {
                    Role::Scheduler => peer.id() == scheduler,
                    Role::Node => revocations.permits(peer.id()),
                },
                router,
            )?,
        };
        let mut tasks = tokio::task::JoinSet::new();
        tokio::pin!(shutdown);
        let result = loop {
            // Backpressure accept rather than accepting and immediately resetting
            // an otherwise valid connection. The process-wide budget spans all listeners.
            let accept = async {
                let connection = Arc::clone(&connections).acquire_owned().await?;
                let process_connection = Arc::clone(&process_connections).acquire_owned().await?;
                Ok::<_, anyhow::Error>((connection, process_connection, socket.accept().await))
            };
            let (connection, process_connection, accepted) = tokio::select! {
                biased;
                () = &mut shutdown => break Ok(()),
                result = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(error)) = result {
                        warn!("distributed connection task terminated: {error}");
                    }
                    continue;
                }
                result = accept => match result {
                    Ok(accepted) => accepted,
                    Err(error) => break Err(error),
                },
            };
            let socket = match accepted {
                Ok((socket, _)) => socket,
                Err(error) if matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                    warn!("distributed listener descriptor exhaustion: {error}");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    continue;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue;
                }
                Err(error) => break Err(error.into()),
            };
            let tls = Arc::clone(&tls);
            let router = router.clone();
            tasks.spawn(async move {
                let _connection = (connection, process_connection);
                let result = tls.serve(socket, router).await;
                if let Err(error) = result {
                    debug!("distributed HTTPS connection ended: {error:#}");
                }
            });
        };
        drop(socket);
        tasks.shutdown().await;
        drop(router);
        let drained = pools.drain(threads).await;
        result.and(drained)
    }
}

#[cfg(test)]
mod dual_stack_tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, TcpStream};

    #[test]
    fn default_data_listener_accepts_both_address_families() -> Result<()> {
        let primary = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 0);
        let listener = bind_data_socket(primary, None)?;
        let bound = listener.local_addr()?;
        let v4 = TcpStream::connect((Ipv4Addr::LOCALHOST, bound.port()))?;
        let (accepted, _) = listener.accept()?;
        drop((v4, accepted));
        if bound.is_ipv6() {
            let v6 = TcpStream::connect((Ipv6Addr::LOCALHOST, bound.port()))?;
            let (accepted, _) = listener.accept()?;
            drop((v6, accepted));
        }
        Ok(())
    }

    #[test]
    fn explicit_ipv4_bind_is_not_widened() -> Result<()> {
        let primary = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
        let listener = bind_data_socket(primary, Some(primary))?;
        assert!(listener.local_addr()?.is_ipv4());
        assert!(listener.local_addr()?.ip().is_loopback());
        Ok(())
    }
}

#[cfg(test)]
mod revocation_tests {
    use super::*;

    #[test]
    fn stale_snapshots_fail_closed_and_revocations_are_monotonic() {
        let state = Revocations::default();
        let a = PeerId::from_digest([1; 32]);
        let b = PeerId::from_digest([2; 32]);
        assert!(!state.permits(a));
        let connection = tokio_util::sync::CancellationToken::new();
        state.update([1; 16], &connection, vec![b]);
        assert!(state.permits(a));
        assert!(!state.permits(b));
        connection.cancel();
        assert!(!state.permits(a));
        state.update(
            [2; 16],
            &tokio_util::sync::CancellationToken::new(),
            Vec::new(),
        );
        assert!(state.permits(a));
        assert!(!state.permits(b));
    }

    #[test]
    fn losing_one_path_preserves_authorization_and_all_paths_share_tombstones() {
        let state = Revocations::default();
        let a = PeerId::from_digest([1; 32]);
        let b = PeerId::from_digest([2; 32]);
        let first = tokio_util::sync::CancellationToken::new();
        let second = tokio_util::sync::CancellationToken::new();
        let disconnected =
            Some("local worker has no live authenticated scheduler revocation subscription");
        let revoked = Some("local worker requester explicitly revoked");
        assert_eq!(state.denial(a), disconnected);
        state.update([1; 16], &first, Vec::new());
        state.update([2; 16], &second, vec![b]);
        first.cancel();
        assert!(state.permits(a));
        assert!(!state.permits(b));
        assert_eq!(state.denial(a), None);
        assert_eq!(state.denial(b), revoked);
        state.update([1; 16], &first, Vec::new());
        second.cancel();
        assert!(!state.permits(a));
        assert_eq!(state.denial(a), disconnected);
        assert_eq!(state.denial(b), revoked);
        let replacement = tokio_util::sync::CancellationToken::new();
        state.update([3; 16], &replacement, Vec::new());
        assert!(state.permits(a));
        assert!(!state.permits(b));
        assert_eq!(state.denial(a), None);
        assert_eq!(state.denial(b), revoked);
    }
}

#[cfg(test)]
mod streaming_tests {
    use super::*;
    use std::io::Write;

    #[tokio::test]
    async fn all_native_get_route_kinds_reject_implicit_head() -> Result<()> {
        use tower::ServiceExt as _;
        let router = routes(
            Router::new()
                .route(
                    "/sync",
                    route(
                        MethodFilter::GET,
                        AdmissionClass::Control,
                        |(): &()| None,
                        |(), _| StatusCode::OK.into_response(),
                    ),
                )
                .route(
                    "/async",
                    async_route(MethodFilter::GET, AdmissionClass::Watch, |_: Arc<()>, _| {
                        std::future::ready(StatusCode::OK.into_response())
                    }),
                )
                .route(
                    "/path/{key}",
                    path_route(
                        MethodFilter::GET,
                        |_: &String| AdmissionClass::Control,
                        |(): &(), _| None,
                        |(), _, _| StatusCode::OK.into_response(),
                    ),
                ),
            (),
        );
        // HEAD must be rejected before authenticated extensions, admission,
        // path handling or application code is required.
        for uri in ["/sync", "/async", "/path/key"] {
            let response = router
                .clone()
                .oneshot(
                    http::Request::builder()
                        .method(http::Method::HEAD)
                        .uri(uri)
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn unfinished_request_body_releases_reader_at_idle_deadline() -> Result<()> {
        let prefix = Bytes::from_static(b"partial archive");
        let source = stream::iter([Ok::<_, io::Error>(prefix.clone())]).chain(stream::pending());
        let mut body = std::pin::pin!(idle_bounded_body(Body::from_stream(source)));
        assert_eq!(body.next().await.transpose()?, Some(prefix));
        let start = tokio::time::Instant::now();
        let Some(Err(error)) = tokio::time::timeout(
            sccache_timing::timeouts().http_body_idle() + Duration::from_secs(1),
            body.next(),
        )
        .await?
        else {
            anyhow::bail!("unfinished request must time out");
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= sccache_timing::timeouts().http_body_idle());
        assert!(body.next().await.is_none());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn progressing_body_may_exceed_one_idle_interval() -> Result<()> {
        let chunks = [b"one".as_slice(), b"two", b"three"];
        let source = stream::iter(chunks).then(|chunk| async move {
            tokio::time::sleep(sccache_timing::timeouts().http_body_idle() / 2).await;
            Ok::<_, io::Error>(Bytes::from_static(chunk))
        });
        let mut body = std::pin::pin!(idle_bounded_body(Body::from_stream(source)));
        let start = tokio::time::Instant::now();
        for chunk in chunks {
            assert_eq!(
                body.next().await.transpose()?,
                Some(Bytes::from_static(chunk))
            );
        }
        assert!(body.next().await.is_none());
        assert!(start.elapsed() > sccache_timing::timeouts().http_body_idle());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn trickling_control_metadata_exhausts_absolute_deadline() -> Result<()> {
        let pools = AdmissionPools::new(1);
        let mut request = Request::fake_http_from(
            "127.0.0.1:0".parse()?,
            "POST",
            "/renew",
            Vec::new(),
            Vec::new(),
        );
        request.admission = pools
            .acquire(AdmissionClass::Control)
            .context("control permit")?;
        let start = tokio::time::Instant::now();
        request.body_deadline = start + AdmissionClass::Control.metadata_body_timeout();
        let source = stream::iter(0..20).then(|_| async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            Ok::<_, io::Error>(Bytes::from_static(b"x"))
        });
        *request.body.get_mut() = Some(RequestBody::Network(Body::from_stream(source)));
        assert!(pools.acquire(AdmissionClass::Control).is_none());
        assert!(pools.acquire(AdmissionClass::Bulk).is_some());
        // Time already spent waiting to parse metadata counts against the
        // admission deadline too.
        tokio::time::sleep(Duration::from_secs(3)).await;
        request.buffer_body(1024).await;
        let error = request.read_buffered(1024).expect_err("absolute deadline");
        assert_eq!(error.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(
            start.elapsed(),
            sccache_timing::timeouts().http_control_body()
        );
        drop(request);
        assert!(pools.acquire(AdmissionClass::Control).is_some());
        Ok(())
    }

    #[tokio::test]
    async fn buffered_metadata_preserves_body_budget_and_extraction_error() -> Result<()> {
        let mut request = Request::fake_http_from(
            "127.0.0.1:0".parse()?,
            "POST",
            "/metadata",
            Vec::new(),
            Vec::new(),
        );
        *request.body.get_mut() = Some(RequestBody::Network(Body::from_stream(stream::iter([
            Ok::<_, io::Error>(Bytes::from_static(b"meta")),
            Ok(Bytes::from_static(b"data")),
        ]))));
        request.buffer_body(8).await;
        assert_eq!(request.read_buffered(8).unwrap(), b"metadata");
        assert!(matches!(
            request.read_buffered(8),
            Err(BoundedReadError::AlreadyExtracted)
        ));
        *request.body.get_mut() = Some(RequestBody::Network(Body::from("oversized")));
        request.buffer_body(8).await;
        assert!(matches!(
            request.read_buffered(8),
            Err(BoundedReadError::TooLarge)
        ));
        *request.body.get_mut() = Some(RequestBody::Network(Body::from_stream(stream::once(
            async { Err::<Bytes, _>(io::Error::other("interrupted body")) },
        ))));
        request.buffer_body(8).await;
        assert!(matches!(
            request.read_buffered(8),
            Err(BoundedReadError::Io(_))
        ));
        drop(request);
        Ok(())
    }

    #[test]
    fn socket_budget_is_independent_of_request_capacity() {
        assert_eq!(connection_capacity(2_048), 1_024);
        assert_eq!(connection_capacity(262_144), 131_072);
        assert_eq!(connection_capacity(u64::MAX), 131_072);
        assert_eq!(LISTENER_CONNECTION_LIMIT, 65_536);
    }

    #[test]
    fn each_lane_has_independent_bounded_capacity() -> Result<()> {
        let pools = AdmissionPools::new(4);
        for (class, count) in [
            (AdmissionClass::Bulk, 4),
            (AdmissionClass::Dispatch, 4),
            (AdmissionClass::Watch, 4),
            (AdmissionClass::Metadata, 4),
            (AdmissionClass::Control, 4),
        ] {
            let permits = (0..count)
                .map(|_| pools.acquire(class).context("reserved lane permit"))
                .collect::<Result<Vec<_>>>()?;
            assert!(pools.acquire(class).is_none());
            for other in [
                AdmissionClass::Bulk,
                AdmissionClass::Dispatch,
                AdmissionClass::Watch,
                AdmissionClass::Metadata,
                AdmissionClass::Control,
            ] {
                if class != other {
                    assert!(pools.acquire(other).is_some());
                }
            }
            drop(permits);
            assert!(pools.acquire(class).is_some());
        }
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_waits_for_detached_admitted_operation() -> Result<()> {
        let pools = Arc::new(AdmissionPools::new(1));
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let (finished, completed) = tokio::sync::oneshot::channel();
        let request = tokio::spawn(blocking_reply(
            pools
                .acquire(AdmissionClass::Control)
                .context("control permit")?,
            move || {
                let _ = entered.send(());
                let _ = blocked.recv();
                let _ = finished.send(());
                StatusCode::OK.into_response()
            },
        ));
        started.await?;
        // Simulate cancellation of the connection while its admitted
        // blocking operation still owns the request state.
        request.abort();
        let _ = request.await;
        let mut drain = std::pin::pin!(pools.drain(1));
        assert!(futures::poll!(&mut drain).is_pending());
        release.send(())?;
        tokio::time::timeout(Duration::from_secs(5), &mut drain).await??;
        completed.await?;
        Ok(())
    }

    #[test]
    fn stalled_response_does_not_occupy_blocking_pool() -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let file = tempfile::tempfile()?;
            let length = (2 * RESPONSE_CHUNK) as u64;
            file.set_len(length)?;
            let truncate = file.try_clone()?;
            let pools = AdmissionPools::new(1);
            let mut body = reader_body(
                file,
                length,
                None,
                pools.acquire(AdmissionClass::Bulk).context("test permit")?,
            )
            .into_data_stream();
            let chunk = tokio::time::timeout(Duration::from_secs(5), body.next())
                .await?
                .context("missing response chunk")??;
            assert_eq!(chunk.len(), RESPONSE_CHUNK);
            tokio::time::timeout(Duration::from_secs(5), tokio::task::spawn_blocking(|| ()))
                .await??;
            assert!(pools.acquire(AdmissionClass::Bulk).is_none());
            // No read-ahead: truncating after the first demand must make the next read fail.
            truncate.set_len(RESPONSE_CHUNK as u64)?;
            assert!(
                body.next()
                    .await
                    .context("missing truncated chunk")?
                    .is_err()
            );
            drop(body);
            assert!(pools.acquire(AdmissionClass::Bulk).is_some());
            Ok(())
        })
    }

    #[tokio::test]
    async fn demand_driven_response_preserves_exact_bytes_and_eof() -> Result<()> {
        let expected = vec![0xa5; RESPONSE_CHUNK + 17];
        let mut file = tempfile::tempfile()?;
        file.write_all(&expected)?;
        let actual = axum::body::to_bytes(
            reader_body(
                file,
                expected.len() as u64,
                None,
                AdmissionPools::new(1)
                    .acquire(AdmissionClass::Bulk)
                    .context("test permit")?,
            ),
            expected.len(),
        )
        .await?;
        assert_eq!(actual.as_ref(), expected.as_slice());
        Ok(())
    }
}
