//! Dedicated native cache listener. Reuse scheduler authentication and job
//! ownership without running filesystem I/O on the scheduling request pool.

use std::{collections::BTreeMap, fs::File, future::Future, sync::Arc, thread, time::Duration};

use super::cluster_http::{
    AdmissionClass, Listener, ListenerKind, ListenerRole, Request, async_route, binary, path_route,
    routes,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    response::{IntoResponse, Response},
    routing::MethodFilter,
};
use bincode::Options;
use http::StatusCode;
use sccache_cluster_identity::{ClusterListener, Role, SchedulerEnrollment};
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::AsyncReadExt;
use tokio_util::io::StreamReader;

use super::{super::transport::BoundedReadError, role_error};
use crate::{
    build_runtime::{
        ActionMode, AdmissionOwnerEvidence, ArchiveLength, BlobEncoding, BlobRef, Direction,
        ExecutionSpec, NativeInputRejected, NativeInputSource, NativeLeaseRejected,
        NativeServiceBusy, NativeSessions, NativeStore, NativeUploadAlreadyStaged, NetworkMeter,
        NetworkSnapshot, PackageCatalog, PackageIdentity, PackageImportLimits, PackagePreparation,
        PackageSource, Peer, RecomputePreparation, SchedulePreparation, ScheduleReservation,
        TreeId, TreeManifest, VerifiedPackage,
        wire::{
            BlobRecipient, BlobSource, BlobSourcePlan, Publisher, RecomputeQuote,
            RecomputeQuoteReply, RecomputeQuoteRequest, RecomputeReserveRequest, RecomputeWitness,
            ScheduleReply, Ticket, UploadHeader,
        },
    },
    config::scheduler::NativeCacheConfig,
    dist::native::{
        BlobSourceRequest, CloseRequest, CommitRequest, InputPrefetchRequest, ManifestRequest,
        OpenTreeRequest, PackageAcquisition, PackageDiscoverRequest, PackageLocator,
        PackagePinRequest, PackageUpstreams, RetainRequest, ScheduleRequest, StatusRequest, codec,
        ingress::{receive_blob, receive_package},
    },
};

pub(super) mod lease_control;
mod maintenance;
mod network;
pub(super) use maintenance::MaintenanceGate;

pub(super) type SourcePlanner<'a> = dyn Fn(BlobRef, BlobRecipient, Option<crate::dist::ServerId>) -> Result<Vec<BlobSource>>
    + Send
    + Sync
    + 'a;

pub(super) type ResultObserver<'a> = dyn Fn(crate::dist::ServerId, crate::dist::JobId, crate::dist::NativeLifecycleEvent<'_>)
    + Send
    + Sync
    + 'a;

pub struct PackageService {
    store: NativeStore,
    network: NetworkMeter,
    limits: PackageImportLimits,
    upstreams: PackageUpstreams,
}

impl PackageService {
    /// Configure an original-package service on a physical worker store.
    /// # Errors
    /// Invalid limits, upstream configuration or HTTP client.
    pub fn new(
        store: NativeStore,
        config: &crate::config::server::NativeWorkerConfig,
    ) -> Result<Option<Self>> {
        let Some(limits) = config.package_import else {
            return Ok(None);
        };
        limits.validate()?;
        let upstreams = PackageUpstreams::new(
            config.package_upstreams.iter().map(|(name, upstream)| {
                (
                    name.clone(),
                    upstream.origin.clone(),
                    Duration::from_secs(upstream.timeout_secs),
                )
            }),
            limits.max_concurrent_imports,
        )?;
        Ok(Some(Self {
            store,
            limits,
            upstreams,
            network: NetworkMeter::default(),
        }))
    }

    /// Share the worker's origin measurements and connection pools with its receiver.
    #[must_use = "use the worker's own upstream transport and meter"]
    pub const fn origin_access(&self) -> (&PackageUpstreams, &NetworkMeter) {
        (&self.upstreams, &self.network)
    }

    pub(in crate::dist) fn lookup(
        &self,
        identity: PackageIdentity,
    ) -> Result<Option<VerifiedPackage>> {
        self.store.lookup_package(identity, self.limits.policy()?)
    }

    pub(in crate::dist) fn rust_manifest(
        &self,
        package: &VerifiedPackage,
    ) -> Result<crate::build_runtime::InstallationManifest> {
        self.store
            .publish_rust_installer(package, self.limits.policy()?.directory)
    }

    pub(in crate::dist) async fn acquire(
        &self,
        locator: PackageLocator,
    ) -> Result<(VerifiedPackage, bool)> {
        let request = self.upstreams.resolve(&locator)?;
        let length = locator.expected_size.map_or(
            ArchiveLength::AtMost(self.limits.max_archive_bytes),
            ArchiveLength::Exact,
        );
        ensure!(
            length.maximum() <= self.limits.max_archive_bytes,
            "upstream package exceeds archive size limit"
        );
        let limits = self.limits;
        let identity = locator.identity;
        let store = self.store.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            store.prepare_package(identity, length, limits, || Ok(()))
        })
        .await??;
        let upload = match prepared {
            PackagePreparation::Cached(package) => return Ok((*package, true)),
            PackagePreparation::Import(upload) => upload,
        };
        let (package, _) = request.receive(upload, length, &self.network).await?;
        Ok((package, false))
    }
    async fn import(&self, request: &mut Request) -> Result<(VerifiedPackage, bool)> {
        let peer = Peer::Node(request.id()).on_path(request.path());
        let stream = request
            .body_stream()
            .context("missing original package body")?;
        let mut input = StreamReader::new(Box::pin(stream));
        let mut header = [0; 44];
        input.read_exact(&mut header).await?;
        let source: PackageSource = sccache_binary_codec::decode(&header, 44)?;
        self.import_source(source, &mut input, Some(peer)).await
    }

    // Both transports use the same verified package ingestion and limits.
    pub(in crate::dist) async fn import_source(
        &self,
        source: PackageSource,
        input: &mut (impl tokio::io::AsyncRead + Unpin + Send),
        peer: Option<Peer>,
    ) -> Result<(VerifiedPackage, bool)> {
        let length = ArchiveLength::Exact(source.size);
        let store = self.store.clone();
        let limits = self.limits;
        let imported = match tokio::task::spawn_blocking(move || {
            store.prepare_package(source.identity, length, limits, || Ok(()))
        })
        .await??
        {
            PackagePreparation::Cached(package) => (*package, true),
            PackagePreparation::Import(upload) => {
                let meter = peer.map(|peer| {
                    self.network
                        .transfer(Direction::Receive, peer, source.size, Some(source.size))
                });
                (
                    receive_package(upload, input, meter, length).await?.0,
                    false,
                )
            }
        };
        Ok(imported)
    }
}

pub(super) type ReplicaPlanner = dyn Fn(
        Arc<crate::build_runtime::RemoteResult>,
        crate::build_runtime::wire::ActionObservation,
        Arc<SourcePlanner<'static>>,
    ) + Send
    + Sync
    + 'static;

#[derive(Clone)]
struct CommitRoutes {
    sessions: Arc<NativeSessions>,
    worker_name: Arc<dyn Fn(crate::dist::ServerId) -> Option<String> + Send + Sync>,
    observe_result: Arc<ResultObserver<'static>>,
    source_plan: Arc<SourcePlanner<'static>>,
    replicate: Option<Arc<ReplicaPlanner>>,
}

async fn commit_response(
    mut request: Request,
    role: &'static str,
    operation: &'static str,
    routes: CommitRoutes,
    limit: usize,
) -> Response {
    let publisher = match request_publisher(&request, role) {
        Ok(publisher) => publisher,
        Err(response) => return *response,
    };
    let result = async {
        let data = request
            .read_bounded(limit)
            .await
            .context("native metadata body")?;
        let CommitRequest {
            ticket,
            retained_after_begin_millis,
            observation,
        } = decode_metadata(&data, limit)?;
        let manifest = routes.sessions.commit_async(ticket, publisher).await?;
        if let (Some(replicate), Some(observation)) = (
            &routes.replicate,
            observation.filter(|sample| sample.valid()),
        ) {
            match routes.sessions.take_replica_source(ticket, publisher) {
                Ok(Some(source)) => replicate(source, observation, Arc::clone(&routes.source_plan)),
                Ok(None) => {}
                Err(error) => debug!("replica source no longer available: {error:#}"),
            }
        }
        tokio::task::spawn_blocking(move || {
            if let Publisher::Worker { peer, job } = publisher {
                (routes.observe_result)(
                    peer,
                    crate::dist::JobId(job),
                    crate::dist::NativeLifecycleEvent::Committed {
                        manifest: &manifest,
                        retained_after_begin: Duration::from_millis(retained_after_begin_millis),
                        observation,
                    },
                );
            }
            encode(&manifest, limit)
        })
        .await?
    }
    .await;
    native_response(operation, result)
}

#[cfg(target_os = "linux")]
pub(super) async fn replica_response(
    request: &mut Request,
    receiver: Arc<crate::dist::native::ReplicaReceiver>,
    limit: usize,
) -> Response {
    if request.header("Content-Type") != Some("application/octet-stream") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let result = async {
        let data = request
            .read_bounded(limit)
            .await
            .map_err(|error| anyhow::anyhow!("replica offer metadata: {error:?}"))?;
        let offer = decode_metadata(&data, limit)?;
        encode(&receiver.pull(offer).await?, limit)
    }
    .await;
    native_response("replica_pull", result)
}

pub(super) async fn package_catalog_response<S: crate::dist::ServerIncoming + 'static>(
    mut request: Request,
    handler: Arc<S>,
    limit: usize,
) -> Response {
    if request.role() != Role::Scheduler {
        return StatusCode::FORBIDDEN.into_response();
    }
    let result = async {
        let bytes = request
            .read_bounded(limit)
            .await
            .context("package catalog request")?;
        let missing: Vec<BlobRef> = decode_metadata(&bytes, limit)?;
        let catalog =
            tokio::task::spawn_blocking(move || handler.handle_package_catalog(&missing)).await??;
        encode(&catalog, limit)
    }
    .await;
    native_response("package_catalog", result)
}

pub(super) async fn package_response(
    mut request: Request,
    operation: &'static str,
    service: Arc<PackageService>,
    limit: usize,
) -> Response {
    if !matches!(request.role(), Role::Node) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let result = async {
        let rust = operation.starts_with("rust_");
        let tree = operation.starts_with("package_tree_");
        let acquire = operation.ends_with("_acquire");
        if operation.ends_with("_lookup") {
            let bytes = request
                .read_bounded(limit)
                .await
                .context("package identity body")?;
            let identity: PackageIdentity = decode_metadata(&bytes, limit)?;
            return tokio::task::spawn_blocking(move || {
                let package = service.lookup(identity)?;
                if rust {
                    let manifest = package
                        .as_ref()
                        .map(|package| service.rust_manifest(package))
                        .transpose()?;
                    encode(&manifest, limit)
                } else if tree {
                    encode(
                        &package.as_ref().map(VerifiedPackage::retained_package),
                        limit,
                    )
                } else {
                    encode(&package.as_ref().map(VerifiedPackage::receipt), limit)
                }
            })
            .await?;
        }
        let (package, reused) = if acquire {
            let bytes = request
                .read_bounded(limit)
                .await
                .context("package locator body")?;
            let locator = sccache_binary_codec::decode(&bytes, u64::try_from(limit)?)?;
            service.acquire(locator).await?
        } else {
            service.import(&mut request).await?
        };
        // Installer recipe publication reads the verified tree and updates the
        // index; only that local work runs on the blocking pool.
        if rust {
            tokio::task::spawn_blocking(move || {
                let package = service.rust_manifest(&package)?;
                if acquire {
                    encode(&PackageAcquisition { package, reused }, limit)
                } else {
                    encode(&package, limit)
                }
            })
            .await?
        } else if tree {
            encode(
                &PackageAcquisition {
                    package: package.retained_package(),
                    reused,
                },
                limit,
            )
        } else if acquire {
            encode(
                &PackageAcquisition {
                    package: package.receipt(),
                    reused,
                },
                limit,
            )
        } else {
            encode(&package.receipt(), limit)
        }
    }
    .await;
    native_response(operation, result)
}

pub(super) type QuotePlanner = dyn Fn(
        crate::dist::NativeAssignment,
        NetworkSnapshot,
        Arc<PackageCatalog>,
        RecomputeWitness,
        u64,
    ) -> Result<Option<RecomputeQuote>>
    + Send
    + Sync
    + 'static;

pub(super) struct PublicationCallbacks<S, O, Q> {
    pub replicate: Option<Arc<ReplicaPlanner>>,
    pub quote: Q,
    pub source_plan: S,
    pub observe_result: O,
    pub scheduler: Arc<dyn crate::dist::SchedulerIncoming>,
}

pub(super) fn spawn<Fut>(
    cache: (
        &NativeCacheConfig,
        crate::build_runtime::OwnerResults,
        &std::path::Path,
        Option<std::net::TcpListener>,
    ),
    tree_transport: Arc<dyn crate::build_runtime::TreeIngressTransport>,
    allocate: impl Fn(crate::dist::NativeAssignment, NetworkSnapshot, Arc<PackageCatalog>) -> Fut
    + Send
    + Sync
    + 'static,
    publication: PublicationCallbacks<
        impl Fn(BlobRef, BlobRecipient, Option<crate::dist::ServerId>) -> Result<Vec<BlobSource>>
        + Send
        + Sync
        + 'static,
        impl Fn(crate::dist::ServerId, crate::dist::JobId, crate::dist::NativeLifecycleEvent<'_>)
        + Send
        + Sync
        + 'static,
        impl Fn(
            crate::dist::NativeAssignment,
            NetworkSnapshot,
            Arc<PackageCatalog>,
            RecomputeWitness,
            u64,
        ) -> Result<Option<RecomputeQuote>>
        + Send
        + Sync
        + 'static,
    >,
    tls: Arc<ClusterListener>,
    enrollment: Arc<SchedulerEnrollment>,
    network: &Arc<NetworkMeter>,
) -> Result<(
    std::net::SocketAddr,
    Arc<NativeSessions>,
    Arc<MaintenanceGate>,
)>
where
    Fut: Future<Output = Result<ScheduleReply>> + Send + 'static,
{
    let (config, results, state_directory, socket) = cache;
    let PublicationCallbacks {
        source_plan,
        observe_result,
        quote,
        scheduler,
        replicate,
    } = publication;
    let socket = match socket {
        Some(socket) => socket,
        None => super::cluster_http::bind_data_socket(config.public_addr, config.bind_address)?,
    };
    let bound = socket.local_addr()?;
    let limits = config.session_limits()?;
    let sessions = Arc::new(NativeSessions::new(results, tree_transport, limits)?);
    let gate = MaintenanceGate::for_scheduler(Arc::clone(&sessions), Arc::clone(&scheduler));
    let observe_result: Arc<ResultObserver<'static>> = Arc::new(observe_result);
    let watch_registrations = register_native_watches(&tls, &sessions, &observe_result)?;
    let source_plan: Arc<SourcePlanner<'static>> = Arc::new(source_plan);
    let commit_routes = CommitRoutes {
        sessions: Arc::clone(&sessions),
        worker_name: Arc::new(move |peer| scheduler.handle_get_worker_name(peer).ok().flatten()),
        observe_result: Arc::clone(&observe_result),
        source_plan: Arc::clone(&source_plan),
        replicate,
    };
    let metadata_limit = config.max_metadata_bytes;
    network::start(
        network,
        state_directory.join("network-path-timing.json"),
        config.public_addr,
    )?;
    let schedule_sessions = Arc::clone(&sessions);
    let quote_sessions = Arc::clone(&sessions);
    let (schedule_network, quote_network) = (Arc::clone(network), Arc::clone(network));
    let retained_sessions = Arc::clone(&sessions);
    let request_sessions = Arc::clone(&sessions);
    drop(sessions);
    let (quote, allocate): (Arc<QuotePlanner>, _) = (Arc::new(quote), Arc::new(allocate));
    let server = Listener::from_socket(
        socket,
        tls,
        ListenerRole::Scheduler(enrollment),
        config.http_threads,
        gate.protect(native_router(
            move |request, role, operation| {
                respond(
                    request,
                    role,
                    operation,
                    NativeServices {
                        sessions: &request_sessions,
                        source_plan: source_plan.as_ref(),
                        observe_result: observe_result.as_ref(),
                    },
                    metadata_limit,
                )
            },
            move |request| {
                schedule_response(
                    request,
                    Arc::clone(&schedule_sessions),
                    Arc::clone(&schedule_network),
                    Arc::clone(&allocate),
                    metadata_limit,
                    sccache_timing::timeouts().scheduler_allocation(),
                )
            },
            move |request| {
                quote_response(
                    request,
                    Arc::clone(&quote_sessions),
                    Arc::clone(&quote_network),
                    Arc::clone(&quote),
                    metadata_limit,
                )
            },
            &commit_routes,
            metadata_limit,
        )),
    )?;
    drop(commit_routes);
    info!("Native cache listening on {bound}");
    spawn_maintenance(Arc::downgrade(&retained_sessions), &gate)?;
    spawn_native_listener(server, watch_registrations)?;
    Ok((bound, retained_sessions, gate))
}

fn spawn_native_listener(
    server: Listener,
    watch_registrations: [sccache_cluster_identity::mesh::ServiceRegistration; 7],
) -> Result<()> {
    thread::Builder::new()
        .name("native-cache-http".into())
        .spawn(move || {
            let _watch_registrations = watch_registrations;
            if let Err(error) = server.run(ListenerKind::SchedulerNative) {
                error!("native cache HTTPS listener terminated: {error:#}");
            }
        })?;
    Ok(())
}

fn register_native_watches(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
    observe: &Arc<ResultObserver<'static>>,
) -> Result<[sccache_cluster_identity::mesh::ServiceRegistration; 7]> {
    Ok([
        register_publication_watch(tls, sessions)?,
        register_input_watch(tls, sessions)?,
        register_dependency_watch(tls, sessions)?,
        register_receipt_watch(tls, sessions)?,
        register_delegation_watch(tls, sessions)?,
        register_admission_watch(tls, sessions)?,
        lease_control::register(tls, sessions, observe)?,
    ])
}

fn register_admission_watch(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
) -> Result<sccache_cluster_identity::mesh::ServiceRegistration> {
    use crate::build_runtime::wire::{AdmissionWatch, MESH_WATCH_ADMISSION};
    let sessions = Arc::downgrade(sessions);
    tls.mesh()
        .register(MESH_WATCH_ADMISSION, move |peer, body| {
            let sessions = sessions.clone();
            async move {
                ensure!(peer.role == Role::Node, "admission requires node identity");
                let watch: AdmissionWatch = sccache_cluster_identity::mesh::decode(&body)?;
                let sessions = sessions
                    .upgrade()
                    .context("native cache is shutting down")?;
                let result = sessions.wait_admission(peer.id, watch).await;
                drop(sessions);
                if result
                    .as_ref()
                    .is_err_and(anyhow::Error::is::<NativeServiceBusy>)
                {
                    return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock).into());
                }
                result?;
                sccache_cluster_identity::mesh::encode(&())
            }
        })
}

fn register_delegation_watch(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
) -> Result<sccache_cluster_identity::mesh::ServiceRegistration> {
    use crate::build_runtime::wire::{DelegationWatch, LeaseRenewalFailure, MESH_WATCH_DELEGATION};
    let sessions = Arc::downgrade(sessions);
    tls.mesh()
        .register(MESH_WATCH_DELEGATION, move |peer, body| {
            let sessions = sessions.clone();
            async move {
                ensure!(
                    peer.role == Role::Node,
                    "delegation requires worker identity"
                );
                let watch: DelegationWatch = sccache_cluster_identity::mesh::decode(&body)?;
                let result = sessions
                    .upgrade()
                    .context("native cache is shutting down")?
                    .wait_execution(watch, peer.id)
                    .await;
                let result = match result {
                    Ok(()) => Ok(()),
                    Err(error) => match error.downcast_ref::<NativeLeaseRejected>() {
                        Some(NativeLeaseRejected::Expired) => Err(LeaseRenewalFailure::Expired),
                        Some(NativeLeaseRejected::Unauthorized) => {
                            Err(LeaseRenewalFailure::Unauthorized)
                        }
                        None => return Err(error),
                    },
                };
                sccache_cluster_identity::mesh::encode(&result)
            }
        })
}

fn register_receipt_watch(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
) -> Result<sccache_cluster_identity::mesh::ServiceRegistration> {
    use crate::build_runtime::wire::{MESH_WATCH_RECEIPTS, ReceiptClaim};
    use futures::{FutureExt as _, StreamExt as _, stream::FuturesUnordered};
    static WATCH_BUDGET: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(262_144);
    let sessions = Arc::downgrade(sessions);
    tls.mesh().register(MESH_WATCH_RECEIPTS, move |peer, body| {
        let sessions = sessions.clone();
        async move {
            ensure!(
                peer.role == Role::Node,
                "receipt ownership requires worker identity"
            );
            let claims: Vec<ReceiptClaim> = sccache_cluster_identity::mesh::decode(&body)?;
            ensure!(
                !claims.is_empty()
                    && claims.len() <= crate::dist::NativeQueueSnapshot::MAX_CAPACITY as usize,
                "invalid receipt watch size"
            );
            let _budget = WATCH_BUDGET.try_acquire_many(u32::try_from(claims.len())?)?;
            let sessions = sessions
                .upgrade()
                .context("native cache is shutting down")?;
            let mut pending = claims
                .into_iter()
                .map(|claim| {
                    let sessions = Arc::clone(&sessions);
                    async move {
                        sessions
                            .wait_receipt_release(claim, peer.id)
                            .await
                            .map(|()| claim)
                    }
                })
                .collect::<FuturesUnordered<_>>();
            drop(sessions);
            let mut released = vec![pending.next().await.context("empty receipt watch")??];
            while let Some(Some(next)) = pending.next().now_or_never() {
                released.push(next?);
            }
            drop(pending);
            sccache_cluster_identity::mesh::encode(&released)
        }
    })
}

fn register_publication_watch(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
) -> Result<sccache_cluster_identity::mesh::ServiceRegistration> {
    use crate::build_runtime::wire::{MESH_WATCH_PUBLICATION, PublicationWatch};
    let sessions = Arc::downgrade(sessions);
    tls.mesh()
        .register(MESH_WATCH_PUBLICATION, move |peer, body| {
            let sessions = sessions.clone();
            async move {
                ensure!(
                    peer.role == Role::Node,
                    "publication observation requires node identity"
                );
                let request: PublicationWatch = codec().with_limit(128).deserialize(&body)?;
                let sessions = sessions
                    .upgrade()
                    .context("native cache is shutting down")?;
                sessions.check_action_origin(request.ticket, peer.id)?;
                let result = sessions
                    .watch_publication(request.ticket, request.preview)
                    .await?;
                drop(sessions);
                Ok(codec().serialize(&result)?)
            }
        })
}

fn register_dependency_watch(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
) -> Result<sccache_cluster_identity::mesh::ServiceRegistration> {
    use crate::build_runtime::wire::{DependencyWatch, MESH_WAIT_DEPENDENCY};
    let sessions = Arc::downgrade(sessions);
    tls.mesh()
        .register(MESH_WAIT_DEPENDENCY, move |peer, body| {
            let sessions = sessions.clone();
            async move {
                ensure!(
                    peer.role == Role::Node,
                    "dependency observation requires node identity"
                );
                let request: DependencyWatch = codec().with_limit(128).deserialize(&body)?;
                let sessions = sessions
                    .upgrade()
                    .context("native cache is shutting down")?;
                let result = sessions
                    .wait_dependency(
                        request.ticket,
                        Publisher::Worker {
                            peer: peer.id,
                            job: request.job,
                        },
                        request.sequence,
                    )
                    .await?;
                drop(sessions);
                Ok(codec().serialize(&result)?)
            }
        })
}

fn register_input_watch(
    tls: &ClusterListener,
    sessions: &Arc<NativeSessions>,
) -> Result<sccache_cluster_identity::mesh::ServiceRegistration> {
    let sessions = Arc::downgrade(sessions);
    tls.mesh().register(
        crate::build_runtime::wire::MESH_WAIT_INPUT,
        move |peer, body| {
            let sessions = sessions.clone();
            async move {
                ensure!(
                    peer.role == Role::Node,
                    "input observation requires node identity"
                );
                let ticket = codec().with_limit(128).deserialize(&body)?;
                let sessions = sessions
                    .upgrade()
                    .context("native cache is shutting down")?;
                let result = sessions
                    .wait_input(ticket, peer.id)
                    .await
                    .map_err(|error| {
                        if error.is::<NativeServiceBusy>()
                            || crate::dist::native::retryable_transport_error(&error)
                        {
                            std::io::Error::new(std::io::ErrorKind::WouldBlock, error).into()
                        } else {
                            error
                        }
                    })?;
                drop(sessions);
                Ok(codec().serialize(&result)?)
            }
        },
    )
}

fn spawn_maintenance(
    maintenance: std::sync::Weak<NativeSessions>,
    gate: &Arc<MaintenanceGate>,
) -> Result<()> {
    let maintenance_gate = Arc::downgrade(gate);
    thread::Builder::new()
        .name("native-cache-maintenance".into())
        .spawn(move || {
            loop {
                let Some(sessions) = maintenance.upgrade() else {
                    break;
                };
                if let Err(error) = sessions.reap() {
                    error!("native session reap failed: {error:#}");
                }
                drop(sessions);
                if let Some(gate) = maintenance_gate.upgrade()
                    && let Err(error) = gate.refresh()
                {
                    error!("maintenance barrier refresh failed: {error:#}");
                }
                thread::sleep(Duration::from_secs(1));
            }
        })?;
    Ok(())
}

/// Unknown operations stay in the bulk lane; only the enumerated protocol
/// operations get access to reserved metadata, dispatch or control capacity.
fn native_admission_class((_, operation): &(String, String)) -> AdmissionClass {
    match operation.as_str() {
        "fail" | "retain_close" | "close" | "inputs_staged" | "input_unavailable"
        | "input_received" | "admission_cancel" => AdmissionClass::Control,
        "admission_open" | "admit" | "status" | "poll_input" | "input_prefetch" | "retain_open"
        | "retain_add" | "blob_sources" | "retain_sources" | "tree_offer" | "tree_open"
        | "package_discover" | "package_pin" | "package_workers" | "trace_live" | "begin"
        | "dependency_request" | "dependency_supply" | "dependency_begin" => {
            AdmissionClass::Metadata
        }
        _ => AdmissionClass::Bulk,
    }
}

// Lease transitions carry only fixed-size tickets, blob identities and
// delivery observations. Keep their input budget independent of manifests.
const SMALL_CONTROL_BODY_LIMIT: usize = 1024;

fn native_router<F, A, Fut, Q, QuoteFuture>(
    handler: F,
    schedule: A,
    quote: Q,
    commits: &CommitRoutes,
    metadata_limit: usize,
) -> Router
where
    F: Fn(&Request, &str, &str) -> Response + Send + Sync + 'static,
    A: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
    Q: Fn(Request) -> QuoteFuture + Send + Sync + 'static,
    QuoteFuture: Future<Output = Response> + Send + 'static,
{
    let admission_sessions = Arc::clone(&commits.sessions);
    let worker_name = Arc::clone(&commits.worker_name);
    let recompute_sessions = Arc::clone(&commits.sessions);
    let router = Router::new()
        .route(
            "/api/v5/native/client/admit",
            async_route(
                MethodFilter::POST,
                AdmissionClass::Metadata,
                move |_: Arc<F>, request| {
                    admit_response(
                        request,
                        Arc::clone(&admission_sessions),
                        Arc::clone(&worker_name),
                        metadata_limit,
                    )
                },
            ),
        )
        .route(
            "/api/v5/native/client/schedule",
            async_route(
                MethodFilter::POST,
                AdmissionClass::Dispatch,
                move |_: Arc<F>, request| schedule(request),
            ),
        )
        .route(
            "/api/v5/native/client/reserve_recompute",
            async_route(
                MethodFilter::POST,
                AdmissionClass::Metadata,
                move |_: Arc<F>, request| {
                    reserve_recompute_response(
                        request,
                        Arc::clone(&recompute_sessions),
                        metadata_limit,
                    )
                },
            ),
        )
        .route(
            "/api/v5/native/client/quote_recompute",
            async_route(
                MethodFilter::POST,
                AdmissionClass::Metadata,
                move |_: Arc<F>, request| quote(request),
            ),
        )
        .route(
            "/api/v5/native/{role}/{operation}",
            path_route(
                MethodFilter::POST,
                native_admission_class,
                move |_, path: &(String, String)| {
                    Some(if native_admission_class(path) == AdmissionClass::Control {
                        metadata_limit.min(SMALL_CONTROL_BODY_LIMIT)
                    } else {
                        metadata_limit
                    })
                },
                |handler: &F, request, (role, operation): (String, String)| {
                    handler(request, &role, &operation)
                },
            ),
        );
    let router = native_retention_routes(router, &commits.sessions, metadata_limit);
    let router = native_worker_metadata_routes(router, commits, metadata_limit);
    routes(
        native_tree_routes(router, &commits.sessions, metadata_limit),
        handler,
    )
}

fn native_retention_routes<F: Send + Sync + 'static>(
    router: Router<Arc<F>>,
    sessions: &Arc<NativeSessions>,
    metadata_limit: usize,
) -> Router<Arc<F>> {
    let retention_sessions = Arc::clone(sessions);
    let package_sessions = Arc::clone(sessions);
    let projection_sessions = Arc::clone(sessions);
    let early_sessions = Arc::clone(sessions);
    router
        .route(
            "/api/v5/native/client/retain_add",
            async_route(
                MethodFilter::POST,
                AdmissionClass::Metadata,
                move |_: Arc<F>, request| {
                    retain_response(request, Arc::clone(&retention_sessions), metadata_limit)
                },
            ),
        )
        .route(
            "/api/v5/native/client/retain_early",
            async_route(
                MethodFilter::POST,
                AdmissionClass::Watch,
                move |_: Arc<F>, request| {
                    early_artifact_response(
                        request,
                        Arc::clone(&early_sessions),
                        metadata_limit,
                        false,
                    )
                },
            ),
        )
        .route(
            "/api/v5/native/client/retain_package",
            async_route(
                MethodFilter::POST,
                AdmissionClass::Metadata,
                move |_: Arc<F>, request| {
                    retain_package_response(request, Arc::clone(&package_sessions), metadata_limit)
                },
            ),
        )
        .route(
            "/api/v5/native/client/retain_projection",
            async_route(
                MethodFilter::POST,
                AdmissionClass::Bulk,
                move |_: Arc<F>, request| {
                    retain_projection_response(
                        request,
                        Arc::clone(&projection_sessions),
                        metadata_limit,
                    )
                },
            ),
        )
}

fn native_worker_metadata_routes<F: Send + Sync + 'static>(
    mut router: Router<Arc<F>>,
    commits: &CommitRoutes,
    metadata_limit: usize,
) -> Router<Arc<F>> {
    let commit = commits.clone();
    router = router.route(
        "/api/v5/native/worker/commit",
        async_route(
            MethodFilter::POST,
            AdmissionClass::Metadata,
            move |_: Arc<F>, request| {
                commit_response(request, "worker", "commit", commit.clone(), metadata_limit)
            },
        ),
    );
    let early_sessions = Arc::clone(&commits.sessions);
    router = router.route(
        "/api/v5/native/worker/early_artifact",
        async_route(
            MethodFilter::POST,
            AdmissionClass::Metadata,
            move |_: Arc<F>, request| {
                early_artifact_response(request, Arc::clone(&early_sessions), metadata_limit, true)
            },
        ),
    );
    let discover = commits.clone();
    router = router.route(
        "/api/v5/native/worker/package_discover",
        async_route(
            MethodFilter::POST,
            AdmissionClass::Metadata,
            move |_: Arc<F>, request| {
                package_discover_response(request, discover.clone(), metadata_limit)
            },
        ),
    );
    let incremental = Arc::clone(&commits.sessions);
    router = router.route(
        "/api/v5/native/worker/incremental_open",
        async_route(
            MethodFilter::POST,
            AdmissionClass::Metadata,
            move |_: Arc<F>, request| {
                incremental_open_response(request, Arc::clone(&incremental), metadata_limit)
            },
        ),
    );
    for (path, supersede) in [
        ("/api/v5/native/worker/incremental_observe", false),
        ("/api/v5/native/worker/incremental_supersede", true),
    ] {
        let sessions = Arc::clone(&commits.sessions);
        router = router.route(
            path,
            async_route(
                MethodFilter::POST,
                AdmissionClass::Metadata,
                move |_: Arc<F>, request| {
                    incremental_control_response(
                        request,
                        Arc::clone(&sessions),
                        metadata_limit,
                        supersede,
                    )
                },
            ),
        );
    }
    let pin = commits.clone();
    router = router.route(
        "/api/v5/native/worker/package_pin",
        async_route(
            MethodFilter::POST,
            AdmissionClass::Metadata,
            move |_: Arc<F>, request| package_pin_response(request, pin.clone(), metadata_limit),
        ),
    );
    router
}

fn native_tree_routes<F: Send + Sync + 'static>(
    mut router: Router<Arc<F>>,
    sessions: &Arc<NativeSessions>,
    metadata_limit: usize,
) -> Router<Arc<F>> {
    for (path, operation, class) in [
        (
            "/api/v5/native/client/poll_input",
            "poll_input",
            AdmissionClass::Metadata,
        ),
        (
            "/api/v5/native/client/complete_input",
            "complete_input",
            AdmissionClass::Metadata,
        ),
        (
            "/api/v5/native/client/tree_offer",
            "tree_offer",
            AdmissionClass::Metadata,
        ),
        (
            "/api/v5/native/client/tree_commit",
            "tree_commit",
            AdmissionClass::Metadata,
        ),
        (
            "/api/v5/native/client/tree_close",
            "tree_close",
            AdmissionClass::Control,
        ),
    ] {
        let sessions = Arc::clone(sessions);
        router = router.route(
            path,
            async_route(MethodFilter::POST, class, move |_: Arc<F>, request| {
                remote_tree_response(request, operation, Arc::clone(&sessions), metadata_limit)
            }),
        );
    }
    router
}

/// The single peer-content endpoint serves scheduler recovery, worker inputs,
/// and client results. Only an exact, recipient-bound capability grants access.
pub(super) fn serve_peer_blob(
    request: &Request,
    authorizer: &dyn crate::dist::JobAuthorizer,
    network: Option<&NetworkMeter>,
    open: impl FnOnce(BlobRef) -> Result<Option<crate::dist::WorkerBlobSource>>,
) -> Result<Response> {
    serve_peer_content(request, authorizer, network, open, false)
}

pub(super) fn serve_peer_archive(
    request: &Request,
    authorizer: &dyn crate::dist::JobAuthorizer,
    open: impl FnOnce(BlobRef) -> Result<Option<crate::dist::WorkerBlobSource>>,
) -> Result<Response> {
    serve_peer_content(request, authorizer, None, open, true)
}

fn serve_peer_content(
    request: &Request,
    authorizer: &dyn crate::dist::JobAuthorizer,
    network: Option<&NetworkMeter>,
    open: impl FnOnce(BlobRef) -> Result<Option<crate::dist::WorkerBlobSource>>,
    original: bool,
) -> Result<Response> {
    use crate::dist::WorkerBlobSource;
    use sccache_cluster_identity::Role;
    let Ok(blob) = metadata::<BlobRef>(request, 40) else {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    };
    let Some(token) = super::bearer_http_auth(request) else {
        return Ok(StatusCode::UNAUTHORIZED.into_response());
    };
    let recipient = match request.role() {
        Role::Scheduler => BlobRecipient::Scheduler,
        Role::Node => BlobRecipient::Node(request.id()),
    };
    if authorizer
        .verify_blob_token(blob, recipient, token)
        .is_err()
    {
        return Ok((StatusCode::UNAUTHORIZED, "invalid peer capability").into_response());
    }
    match open(blob)? {
        Some(WorkerBlobSource::Physical(file, encoding)) if original => {
            use std::io::{Seek, SeekFrom};
            let file = if encoding == BlobEncoding::Raw {
                file
            } else {
                // A digest may already have been stored with CAS compression.
                // Restore original bytes only in this uncommon case.
                let mut decoded = crate::build_runtime::BlobReader::open(file, encoding)?;
                let mut original = tempfile::tempfile()?;
                std::io::copy(&mut decoded, &mut original)?;
                original.seek(SeekFrom::Start(0))?;
                original
            };
            ensure!(
                file.metadata()?.len() == blob.size,
                "original archive length mismatch"
            );
            let mut response = request.file_body(file, blob.size, None);
            response.headers_mut().insert(
                "x-sccache-cas-encoding",
                http::HeaderValue::from_static(BlobEncoding::Raw.http_value()),
            );
            Ok(response)
        }
        Some(WorkerBlobSource::Physical(file, encoding)) => physical_blob_response(
            request,
            file,
            encoding,
            network.map(|meter| (meter, recipient, blob)),
        ),
        Some(WorkerBlobSource::Logical(reader)) if !original => {
            let meter =
                network.map(|network| blob_transfer_meter(request, network, recipient, blob, None));
            let mut response = request.compressed_logical_body(reader, blob.size, meter)?;
            set_wire_encoding(&mut response);
            Ok(response)
        }
        Some(WorkerBlobSource::Logical(_)) | None => Ok(StatusCode::NOT_FOUND.into_response()),
    }
}

fn blob_transfer_meter(
    request: &Request,
    network: &NetworkMeter,
    recipient: BlobRecipient,
    blob: BlobRef,
    exact: Option<u64>,
) -> crate::build_runtime::TransferMeter {
    let peer = match recipient {
        BlobRecipient::Node(id) => Peer::Node(id),
        BlobRecipient::Scheduler => Peer::Other,
    }
    .on_path(request.path());
    network
        .transfer(Direction::Send, peer, blob.size, exact)
        .with_blob(blob.id)
}

fn set_wire_encoding(response: &mut Response) {
    response.headers_mut().insert(
        "x-sccache-cas-encoding",
        http::HeaderValue::from_static(BlobEncoding::ZstdChunks.http_value()),
    );
}

pub(super) fn physical_blob_response(
    request: &Request,
    file: File,
    encoding: BlobEncoding,
    trace: Option<(&NetworkMeter, BlobRecipient, BlobRef)>,
) -> Result<Response> {
    let length = file.metadata()?.len();
    let meter = trace.map(|(network, recipient, blob)| {
        let exact = (encoding != BlobEncoding::Raw).then_some(length);
        blob_transfer_meter(request, network, recipient, blob, exact)
    });
    let mut response = if encoding == BlobEncoding::Raw {
        // A raw indexed blob is compressed on demand for the wire, without
        // pre-reading or spooling the complete physical blob.
        request.compressed_file_body(file, length, meter)?
    } else {
        request.file_body(file, length, meter)
    };
    set_wire_encoding(&mut response);
    Ok(response)
}

#[derive(Clone, Copy)]
struct NativeServices<'a> {
    sessions: &'a NativeSessions,
    source_plan: &'a SourcePlanner<'a>,
    observe_result: &'a ResultObserver<'a>,
}

fn respond(
    request: &Request,
    role: &str,
    operation: &str,
    services: NativeServices<'_>,
    limit: usize,
) -> Response {
    let publisher = match request_publisher(request, role) {
        Ok(publisher) => publisher,
        Err(response) => return *response,
    };
    native_response(
        operation,
        dispatch(request, services, publisher, operation, limit),
    )
}

fn request_publisher(
    request: &Request,
    role: &str,
) -> std::result::Result<Publisher, Box<Response>> {
    if request.header("Content-Type") != Some("application/octet-stream") {
        return Err(Box::new(StatusCode::BAD_REQUEST.into_response()));
    }
    Ok(match role {
        "client" => {
            if let Some(response) = role_error(request, Role::Node) {
                return Err(Box::new(response));
            }
            Publisher::Client
        }
        "worker" => {
            if let Some(response) = role_error(request, Role::Node) {
                return Err(Box::new(response));
            }
            let server = request.id();
            let Some(job) = request
                .header("X-Sccache-Native-Job")
                .and_then(|job| job.parse::<u64>().ok())
            else {
                return Err(Box::new(StatusCode::BAD_REQUEST.into_response()));
            };
            Publisher::Worker { peer: server, job }
        }
        _ => return Err(Box::new(StatusCode::NOT_FOUND.into_response())),
    })
}

async fn remote_tree_response(
    mut request: Request,
    operation: &str,
    sessions: Arc<NativeSessions>,
    limit: usize,
) -> Response {
    if let Err(response) = request_publisher(&request, "client") {
        return *response;
    }
    let sender = request.id();
    let body_limit = if operation == "tree_close" {
        limit.min(SMALL_CONTROL_BODY_LIMIT)
    } else {
        limit
    };
    let result = async {
        let data = request
            .read_bounded(body_limit)
            .await
            .context("remote tree control")?;
        match operation {
            "poll_input" => encode(
                &sessions
                    .poll_input(decode_metadata(&data, limit)?, sender)
                    .await?,
                limit,
            ),
            "complete_input" => {
                let (ticket, demand, remote) = decode_metadata(&data, limit)?;
                sessions
                    .complete_input(ticket, sender, demand, remote)
                    .await?;
                encode(&(), limit)
            }
            "tree_offer" => encode(
                &sessions
                    .offer_remote_tree(sender, decode_metadata(&data, limit)?)
                    .await?,
                limit,
            ),
            "tree_commit" => encode(
                &sessions
                    .commit_remote_tree(decode_metadata(&data, limit)?, sender)
                    .await?,
                limit,
            ),
            "tree_close" => {
                sessions
                    .close_remote_tree(decode_metadata(&data, limit)?, sender)
                    .await?;
                encode(&(), limit)
            }
            _ => Ok(StatusCode::NOT_FOUND.into_response()),
        }
    }
    .await;
    native_response(operation, result)
}

/// Metadata-only control is exclusively available to the authenticated scheduler.
pub(super) async fn worker_ingress_control(
    mut request: Request,
    service: Arc<crate::build_runtime::TreeIngress>,
    limit: usize,
) -> Response {
    if let Some(response) = role_error(&request, Role::Scheduler) {
        return response;
    }
    if request.header("Content-Type") != Some("application/octet-stream") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let result = async {
        let data = request
            .read_bounded(limit)
            .await
            .context("tree ingress control")?;
        let operation: crate::build_runtime::wire::TreeIngressRequest =
            decode_metadata(&data, limit)?;
        ensure!(
            matches!(
                operation,
                crate::build_runtime::wire::TreeIngressRequest::Offer { .. }
                    | crate::build_runtime::wire::TreeIngressRequest::Refresh { .. }
                    | crate::build_runtime::wire::TreeIngressRequest::Commit { .. }
            ),
            "wrong worker ingress control lane"
        );
        encode(&service.handle(operation).await?, limit)
    }
    .await;
    native_response("tree_ingress", result)
}

/// The upload principal is taken from mTLS, never from untrusted metadata.
pub(super) async fn worker_ingress_upload(
    mut request: Request,
    service: Arc<crate::build_runtime::TreeIngress>,
    network: Option<&NetworkMeter>,
) -> Response {
    if !matches!(request.role(), Role::Node) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let sender = request.id();
    let peer = Peer::Node(sender).on_path(request.path());
    if request.header("Content-Type") != Some("application/octet-stream") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let result = async {
        let stream = request.body_stream().context("missing tree upload body")?;
        let mut input = StreamReader::new(Box::pin(stream));
        let mut header = [0; 73];
        input.read_exact(&mut header).await?;
        let header: UploadHeader = sccache_binary_codec::decode(&header, 73)?;
        let encoding = BlobEncoding::try_from(header.encoding)?;
        let (claim, stager) = tokio::task::spawn_blocking(move || {
            service.prepare_upload(header.ticket, sender, header.blob, encoding)
        })
        .await??;
        let meter = network.map(|network| {
            network
                .transfer(Direction::Receive, peer, header.blob.size, None)
                .with_blob(header.blob.id)
        });
        let stager = receive_blob(stager, &mut input, meter, |error| {
            anyhow::Error::new(error).context(NativeServiceBusy)
        })
        .await
        .map_err(|error| NativeInputRejected::classify(error, NativeInputSource::Transport))?;
        tokio::task::spawn_blocking(move || {
            claim.finish(stager.finish().map_err(|error| {
                NativeInputRejected::classify(error, NativeInputSource::Transport)
            })?)
        })
        .await??;
        encode(&crate::build_runtime::wire::TreeUploadReply::Staged, 16)
    }
    .await;
    match result {
        Err(error) if error.is::<NativeUploadAlreadyStaged>() => native_response(
            "tree_upload",
            encode(
                &crate::build_runtime::wire::TreeUploadReply::AlreadyStaged,
                16,
            ),
        ),
        result => native_response("tree_upload", result),
    }
}

async fn incremental_control_response(
    mut request: Request,
    sessions: Arc<NativeSessions>,
    limit: usize,
    supersede: bool,
) -> Response {
    let publisher = match request_publisher(&request, "worker") {
        Ok(publisher) => publisher,
        Err(response) => return *response,
    };
    let result = async {
        let data = request.read_bounded(limit).await?;
        if supersede {
            let notice = decode_metadata(&data, limit)?;
            encode(
                &sessions.supersede_incremental(publisher, notice).await?,
                limit,
            )
        } else {
            let ticket = decode_metadata(&data, limit)?;
            encode(
                &sessions.incremental_predecessors(ticket, publisher).await?,
                limit,
            )
        }
    }
    .await;
    native_response("incremental_control", result)
}

async fn incremental_open_response(
    mut request: Request,
    sessions: Arc<NativeSessions>,
    limit: usize,
) -> Response {
    let publisher = match request_publisher(&request, "worker") {
        Ok(publisher) => publisher,
        Err(response) => return *response,
    };
    let result = async {
        let data = request
            .read_bounded(SMALL_CONTROL_BODY_LIMIT.min(limit))
            .await?;
        let ticket = decode_metadata(&data, limit)?;
        encode(&sessions.open_incremental(ticket, publisher).await?, limit)
    }
    .await;
    native_response("incremental_open", result)
}

async fn package_discover_response(
    mut request: Request,
    routes: CommitRoutes,
    limit: usize,
) -> Response {
    let publisher = match request_publisher(&request, "worker") {
        Ok(publisher) => publisher,
        Err(response) => return *response,
    };
    let result = async {
        let data = request
            .read_bounded(limit)
            .await
            .context("package discovery request")?;
        let PackageDiscoverRequest { ticket, missing } = decode_metadata(&data, limit)?;
        let discovery = routes
            .sessions
            .discover_packages(ticket, publisher, &missing)
            .await?;
        encode(&discovery, limit)
    }
    .await;
    native_response("package_discover", result)
}

async fn package_pin_response(
    mut request: Request,
    routes: CommitRoutes,
    limit: usize,
) -> Response {
    let publisher = match request_publisher(&request, "worker") {
        Ok(publisher) => publisher,
        Err(response) => return *response,
    };
    let Publisher::Worker { peer, .. } = publisher else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let result = async {
        let data = request
            .read_bounded(limit)
            .await
            .context("package pin request")?;
        let PackagePinRequest { ticket, selected } = decode_metadata(&data, limit)?;
        let confirmed = routes
            .sessions
            .pin_packages(ticket, publisher, &selected)
            .await?;
        let mut sources = Vec::new();
        for selection in confirmed {
            if let Some(source) = (routes.source_plan)(
                selection.blob,
                BlobRecipient::Node(peer),
                Some(selection.owner),
            )?
            .into_iter()
            .find(|source| source.peer == selection.owner)
            {
                sources.push((selection.blob, source));
            }
        }
        encode(&sources, limit)
    }
    .await;
    native_response("package_pin", result)
}

fn trace_admission_owner(
    span: &mut crate::latency_trace::SpanGuard,
    owner: AdmissionOwnerEvidence,
    worker_name: &dyn Fn(crate::dist::ServerId) -> Option<String>,
) {
    use crate::build_runtime::ContentId;
    match owner {
        AdmissionOwnerEvidence::Hit {
            result,
            worker,
            logical_bytes,
            blobs,
        } => {
            span.attribute("sccache.result_id", ContentId(result.0).to_hex());
            span.attribute("sccache.owner_worker_id", worker.to_string());
            span.attribute(
                "sccache.owner_worker",
                worker_name(worker).unwrap_or_else(|| "unknown".into()),
            );
            span.attribute("sccache.result_logical_bytes", logical_bytes.to_string());
            span.attribute("sccache.result_blobs", blobs.to_string());
        }
        AdmissionOwnerEvidence::Unavailable { previous, evidence } => {
            span.attribute("sccache.previous_result_id", ContentId(previous.0).to_hex());
            if let Some(worker) = evidence.preferred_worker {
                span.attribute("sccache.owner_preferred_worker_id", worker.to_string());
                span.attribute(
                    "sccache.owner_preferred_worker",
                    worker_name(worker).unwrap_or_else(|| "unknown".into()),
                );
            }
            for (name, count) in [
                ("sccache.owner_live_workers", evidence.live_workers),
                ("sccache.owner_missing_content", evidence.missing_content),
                ("sccache.owner_capacity", evidence.capacity),
                ("sccache.owner_expired", evidence.expired),
                ("sccache.owner_probe_errors", evidence.probe_errors),
                ("sccache.owner_task_errors", evidence.task_errors),
            ] {
                span.attribute(name, count.to_string());
            }
            if let Some(live) = evidence.preferred_live {
                span.attribute("sccache.owner_preferred_live", live.to_string());
            }
        }
    }
}

async fn admit_response(
    mut request: Request,
    sessions: Arc<NativeSessions>,
    worker_name: Arc<dyn Fn(crate::dist::ServerId) -> Option<String> + Send + Sync>,
    limit: usize,
) -> Response {
    if let Err(response) = request_publisher(&request, "client") {
        return *response;
    }
    let owner = request.id();
    let result = async {
        let data = request
            .read_bounded(limit)
            .await
            .context("native admission body")?;
        let (ticket, trace, input, mode, declared): (
            Ticket,
            Option<crate::latency_trace::TraceContext>,
            ExecutionSpec,
            ActionMode,
            BTreeMap<TreeId, TreeManifest>,
        ) = decode_metadata(&data, limit)?;
        ensure!(
            trace.is_none_or(crate::latency_trace::TraceContext::valid),
            "invalid admission trace context"
        );
        let mut span = trace
            .filter(|_| crate::latency_trace::enabled())
            .map(|parent| {
                crate::latency_trace::SpanGuard::new(
                    parent,
                    "sccache-scheduler",
                    "native_admission",
                )
            });
        let decision = sessions
            .admit(
                ticket,
                owner,
                trace,
                input.action_request()?,
                mode,
                declared,
            )
            .await;
        if let Some(span) = &mut span {
            match &decision {
                Ok(decision) => {
                    span.attribute(
                        "sccache.action_key",
                        blake3::Hash::from_bytes(decision.action().0)
                            .to_hex()
                            .to_string(),
                    );
                    span.attribute("sccache.admission_reason", decision.reason().name().into());
                    if let Some(owner) = decision.owner() {
                        trace_admission_owner(span, owner, worker_name.as_ref());
                    }
                    span.succeed();
                }
                Err(error) => {
                    let reason = if error.is::<NativeServiceBusy>() {
                        "busy"
                    } else {
                        "error"
                    };
                    span.attribute("sccache.admission_reason", reason.into());
                }
            }
        }
        encode(decision?.reply(), limit)
    }
    .await;
    native_response("admit", result)
}

async fn early_artifact_response(
    mut request: Request,
    sessions: Arc<NativeSessions>,
    limit: usize,
    publish: bool,
) -> Response {
    let (role, operation) = if publish {
        ("worker", "early_artifact")
    } else {
        ("client", "retain_early")
    };
    let publisher = match request_publisher(&request, role) {
        Ok(publisher) => publisher,
        Err(response) => return *response,
    };
    let result = async {
        let data = request
            .read_bounded(limit)
            .await
            .context("early artifact body")?;
        if publish {
            let (ticket, receipt) = decode_metadata(&data, limit)?;
            encode(
                &sessions
                    .publish_early_artifact(ticket, publisher, receipt)
                    .await?,
                limit,
            )
        } else {
            let (group, action, requested) = decode_metadata(&data, limit)?;
            encode(
                &sessions
                    .retain_next_early_artifact(group, action, request.id(), requested)
                    .await?,
                limit,
            )
        }
    }
    .await;
    native_response(operation, result)
}

async fn retain_response(
    mut request: Request,
    sessions: Arc<NativeSessions>,
    limit: usize,
) -> Response {
    if let Err(response) = request_publisher(&request, "client") {
        return *response;
    }
    let owner = request.id();
    let result = async {
        let data = request
            .read_bounded(limit)
            .await
            .context("native retention body")?;
        let RetainRequest {
            group,
            action,
            result,
        } = decode_metadata(&data, limit)?;
        sessions.check_action_origin(action, owner)?;
        sessions.retain_result(group, action, result, owner).await?;
        encode(&(), limit)
    }
    .await;
    native_response("retain_add", result)
}

async fn retain_package_response(
    mut request: Request,
    sessions: Arc<NativeSessions>,
    limit: usize,
) -> Response {
    if let Err(response) = request_publisher(&request, "client") {
        return *response;
    }
    let owner = request.id();
    let result = async {
        let data = request
            .read_bounded(limit)
            .await
            .context("native package retention body")?;
        let (group, package) = decode_metadata(&data, limit)?;
        encode(
            &sessions.retain_package(group, package, owner).await?,
            limit,
        )
    }
    .await;
    native_response("retain_package", result)
}

async fn retain_projection_response(
    mut request: Request,
    sessions: Arc<NativeSessions>,
    limit: usize,
) -> Response {
    if let Err(response) = request_publisher(&request, "client") {
        return *response;
    }
    let owner = request.id();
    let result = async {
        let body_limit = limit.min(64 + crate::build_runtime::wire::MAX_SOURCE_BATCH * 40);
        let data = request
            .read_bounded(body_limit)
            .await
            .context("archive projection body")?;
        let (group, originals): (crate::build_runtime::wire::Ticket, Vec<BlobRef>) =
            decode_metadata(&data, body_limit)?;
        encode(
            &sessions
                .project_retained_archives(group, owner, &originals)
                .await?,
            limit,
        )
    }
    .await;
    native_response("retain_projection", result)
}

/// Derivation runs in the bulk lane, separately from owner control traffic.
pub(super) fn owner_projection_response(
    request: &Request,
    limit: usize,
    handle: impl FnOnce(
        crate::build_runtime::wire::OwnerLeaseRequest,
    ) -> Result<crate::build_runtime::wire::OwnerLeaseReply>,
) -> Response {
    use crate::build_runtime::wire::OwnerLeaseRequest;
    if request.role() != Role::Scheduler {
        return StatusCode::FORBIDDEN.into_response();
    }
    let result = (|| {
        let body_limit =
            limit.min(64 + crate::build_runtime::wire::MAX_ARCHIVE_PROJECTION_BATCH * 40);
        let operation = metadata(request, body_limit)?;
        ensure!(
            matches!(operation, OwnerLeaseRequest::ProjectArchives { .. }),
            "expected archive projection"
        );
        encode(&handle(operation)?, limit)
    })();
    native_response("owner_projection", result)
}

async fn reserve_recompute_response(
    mut request: Request,
    sessions: Arc<NativeSessions>,
    limit: usize,
) -> Response {
    if request.header("Content-Type") != Some("application/octet-stream") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if let Some(response) = role_error(&request, Role::Node) {
        return response;
    }
    let requester = request.id();
    let result = async {
        let data = request
            .read_bounded(limit)
            .await
            .context("native recompute reservation body")?;
        let (ticket, reservation): (Ticket, RecomputeReserveRequest) =
            decode_metadata(&data, limit)?;
        sessions.check_action_origin(reservation.comparison.ticket, requester)?;
        encode(
            &sessions
                .reserve_recompute(ticket, reservation, requester)
                .await?,
            limit,
        )
    }
    .await;
    native_response("reserve_recompute", result)
}

/// The quote path is authenticated and bounded, but never allocates a job
/// or reserves the action's compile flight. It cannot grant worker capacity.
async fn quote_response(
    mut request: Request,
    sessions: Arc<NativeSessions>,
    network: Arc<NetworkMeter>,
    quote: Arc<QuotePlanner>,
    limit: usize,
) -> Response {
    if request.header("Content-Type") != Some("application/octet-stream") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if let Some(response) = role_error(&request, Role::Node) {
        return response;
    }
    let requester = request.id();
    let result = async {
        let data = request
            .read_bounded(limit)
            .await
            .context("native quote body")?;
        let RecomputeQuoteRequest {
            ticket,
            spec,
            selected,
            missing,
            declared,
            receiver,
        } = decode_metadata(&data, limit)?;
        sessions.check_action_origin(ticket, requester)?;
        ensure!(receiver.valid(), "invalid client delivery telemetry");
        let selection = crate::build_runtime::wire::DeliverySelection::new(&spec, selected)?;
        let profile = selection.profile;
        let prepared = sessions
            .prepare_recompute_quote(
                ticket,
                spec.action_request()?,
                selection.outputs,
                missing,
                declared,
            )
            .await?;
        let prepared = match prepared {
            RecomputePreparation::Ready(prepared) => prepared,
            RecomputePreparation::MissingInputs { trees } => {
                return encode(&RecomputeQuoteReply::MissingInputs { trees }, limit);
            }
            RecomputePreparation::Unavailable => {
                return encode(&RecomputeQuoteReply::Unavailable, limit);
            }
        };
        let blobs: Vec<_> = prepared
            .blobs
            .iter()
            .map(|(&id, &size)| BlobRef { id, size })
            .collect();
        let mut packages = sessions.placement_package_catalog(&blobs).await;
        packages.restrict_to_trees(prepared.trees.iter().map(AsRef::as_ref));
        let reply = tokio::task::spawn_blocking(move || {
            let mut snapshot = network.snapshot();
            snapshot.interfaces = crate::dist::cluster::interface_report();
            let assignment = crate::dist::NativeAssignment {
                scheduler_incarnation: 0,
                trace: None,
                ticket,
                spec,
                input_blobs: prepared.blobs,
                input_closure: crate::dist::NativeInputClosure::from_trees(prepared.trees),
                estimated_result_bytes: None,
                receiver: Some((requester, receiver)),
                delivery_profile: Some(profile),
                recompute: None,
            };
            quote(
                assignment,
                snapshot,
                Arc::new(packages),
                prepared.witness,
                prepared.remote_fraction,
            )
        })
        .await??;
        encode(
            &reply.map_or(RecomputeQuoteReply::Unavailable, RecomputeQuoteReply::Quote),
            limit,
        )
    }
    .await;
    native_response("quote_recompute", result)
}

// Prepare immutable placement inputs on the blocking pool; the worker RPC
// itself is a future and holds neither a session lock nor a blocking thread.
async fn schedule_response<A, Fut>(
    mut request: Request,
    sessions: Arc<NativeSessions>,
    network: Arc<NetworkMeter>,
    allocate: Arc<A>,
    limit: usize,
    allocation_timeout: Duration,
) -> Response
where
    A: Fn(crate::dist::NativeAssignment, NetworkSnapshot, Arc<PackageCatalog>) -> Fut
        + Send
        + Sync
        + 'static,
    Fut: Future<Output = Result<ScheduleReply>> + Send,
{
    if request.header("Content-Type") != Some("application/octet-stream") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if let Some(response) = role_error(&request, Role::Node) {
        return response;
    }
    let requester = request.id();
    let result = async {
        let bytes = request
            .read_bounded(limit)
            .await
            .context("native schedule body")?;
        let schedule: ScheduleRequest = sccache_binary_codec::decode(&bytes, limit as u64)?;
        sessions.check_action_origin(schedule.ticket, requester)?;
        ensure!(
            schedule
                .trace
                .is_none_or(crate::latency_trace::TraceContext::valid),
            "invalid schedule trace context"
        );
        let mut trace = schedule
            .trace
            .filter(|_| crate::latency_trace::enabled())
            .map(|parent| {
                crate::latency_trace::SpanGuard::new(parent, "sccache-scheduler", "allocate_worker")
            });
        let result = tokio::time::timeout(allocation_timeout, async {
            let placement_sessions = Arc::clone(&sessions);
            let prepared = tokio::task::spawn_blocking(move || {
                prepare_schedule(&sessions, &network, requester, schedule)
            })
            .await??;
            match prepared {
                Ok((reservation, assignment, snapshot, trees)) => {
                    let blobs: Vec<_> = assignment
                        .input_blobs
                        .iter()
                        .map(|(&id, &size)| BlobRef { id, size })
                        .collect();
                    let mut packages = placement_sessions.placement_package_catalog(&blobs).await;
                    drop(placement_sessions);
                    packages.restrict_to_trees(trees.iter().map(AsRef::as_ref));
                    let reply = allocate(assignment, snapshot, Arc::new(packages)).await;
                    tokio::task::spawn_blocking(move || reservation.finish(reply?)).await?
                }
                Err(replay) => Ok(replay),
            }
        })
        .await
        .map_err(|error| anyhow::Error::new(error).context(NativeServiceBusy))
        .and_then(std::convert::identity);
        if let Some(trace) = &mut trace
            && result.is_ok()
            && !matches!(&result, Ok(ScheduleReply::Unavailable { .. }))
        {
            trace.succeed();
        }
        let reply = result?;
        encode(&reply, limit)
    }
    .await;
    native_response("schedule", result)
}

type PreparedSchedule = (
    ScheduleReservation,
    crate::dist::NativeAssignment,
    NetworkSnapshot,
    Vec<Arc<BTreeMap<crate::build_runtime::ContentId, u64>>>,
);

fn prepare_schedule(
    sessions: &NativeSessions,
    network: &NetworkMeter,
    requester: crate::dist::ServerId,
    schedule: ScheduleRequest,
) -> Result<std::result::Result<PreparedSchedule, ScheduleReply>> {
    let ScheduleRequest {
        ticket,
        trace,
        spec,
        receiver,
        selected,
    } = schedule;
    ensure!(receiver.valid(), "invalid client delivery telemetry");
    let request = spec.action_request()?;
    let selection = crate::build_runtime::wire::DeliverySelection::new(&spec, selected)?;
    let profile = selection.profile;
    let mut reservation = {
        let prepared = sessions.prepare_schedule(ticket, &request, requester, selection)?;
        match prepared {
            SchedulePreparation::Replay(reply) => return Ok(Err(reply)),
            SchedulePreparation::Dispatch(reservation) => reservation,
        }
    };
    let recompute = reservation.recompute_constraint();
    let (inputs, trees) = reservation.placement_inputs();
    let mut snapshot = network.snapshot();
    snapshot.interfaces = crate::dist::cluster::interface_report();
    Ok(Ok((
        reservation,
        crate::dist::NativeAssignment {
            scheduler_incarnation: 0,
            trace,
            ticket,
            spec,
            input_blobs: inputs,
            input_closure: crate::dist::NativeInputClosure::from_trees(trees.clone()),
            estimated_result_bytes: None,
            receiver: Some((requester, receiver)),
            delivery_profile: Some(profile),
            recompute,
        },
        snapshot,
        trees,
    )))
}

fn native_response(operation: &str, result: Result<Response>) -> Response {
    if let Err(error) = &result
        && let Some(body_error) = error.downcast_ref::<BoundedReadError>()
    {
        return body_error.status().into_response();
    }
    match result {
        Ok(response) => response,
        Err(error) if error.is::<NativeInputRejected>() => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "native input bytes rejected",
        )
            .into_response(),
        Err(error) if error.is::<crate::build_runtime::StageSpaceExhausted>() => {
            debug!("Native cache {operation} waiting for storage: {error:#}");
            (StatusCode::SERVICE_UNAVAILABLE, "native cache storage busy").into_response()
        }
        Err(error) if error.is::<NativeServiceBusy>() => {
            (StatusCode::SERVICE_UNAVAILABLE, "native service busy").into_response()
        }
        Err(error) if error.is::<crate::build_runtime::BlobDestinationError>() => {
            error!("Native cache {operation} destination failed: {error:#}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "native cache destination failed",
            )
                .into_response()
        }
        Err(error) if error.is::<NativeLeaseRejected>() => {
            match error.downcast_ref::<NativeLeaseRejected>() {
                Some(NativeLeaseRejected::Expired) => {
                    (StatusCode::GONE, "native lease lost").into_response()
                }
                Some(NativeLeaseRejected::Unauthorized) => {
                    (StatusCode::FORBIDDEN, "native lease owner mismatch").into_response()
                }
                None => {
                    error!("Native cache {operation} failed: {error:#}");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "native lease service failed",
                    )
                        .into_response()
                }
            }
        }
        Err(error) if operation == "tree_upload" => {
            error!("Native cache {operation} failed: {error:#}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "native tree upload failed",
            )
                .into_response()
        }
        Err(error) => {
            // Do not return host paths, auth tokens or raw internal metadata
            // to callers. The service log carries diagnostic context.
            warn!("Native cache {operation} rejected: {error:#}");
            (StatusCode::CONFLICT, "native cache operation rejected").into_response()
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single exhaustive protocol dispatch preserves the operation-level authorization checks alongside each wire decoder"
)]
fn dispatch(
    request: &Request,
    services: NativeServices<'_>,
    publisher: Publisher,
    operation: &str,
    limit: usize,
) -> Result<Response> {
    let NativeServices {
        sessions,
        observe_result,
        source_plan,
    } = services;
    match operation {
        "admission_open" if publisher == Publisher::Client => {
            let (): () = metadata(request, limit)?;
            encode(&sessions.open_admission(request.id())?, limit)
        }
        "admission_cancel" if publisher == Publisher::Client => {
            sessions.cancel_admission(metadata(request, limit)?, request.id())?;
            encode(&(), limit)
        }
        "package_workers" if publisher == Publisher::Client => encode(&sessions.workers()?, limit),
        "trace_live" if publisher == Publisher::Client => {
            sessions.report_live_traces(request.id(), metadata(request, limit.min(512 * 1024))?)?;
            encode(&(), limit)
        }
        "input_prefetch" if matches!(publisher, Publisher::Worker { .. }) => {
            let InputPrefetchRequest { ticket, missing } = metadata(request, limit)?;
            sessions.request_inputs(ticket, publisher, missing)?;
            encode(&(), limit)
        }
        "input_received" if matches!(publisher, Publisher::Worker { .. }) => {
            let (ticket, blob) = metadata(request, limit)?;
            sessions.input_received(ticket, publisher, blob)?;
            encode(&(), limit)
        }
        "dependency_request" if matches!(publisher, Publisher::Worker { .. }) => {
            let (ticket, demand) = metadata(request, limit)?;
            encode(
                &sessions.dependency_request(ticket, publisher, demand)?,
                limit,
            )
        }
        "dependency_supply" if publisher == Publisher::Client => {
            let (ticket, supply) = metadata(request, limit)?;
            sessions.dependency_supply(ticket, request.id(), supply)?;
            encode(&(), limit)
        }
        "dependency_begin" if matches!(publisher, Publisher::Worker { .. }) => {
            let (ticket, manifest) = metadata(request, limit)?;
            sessions.dependency_begin(ticket, publisher, manifest)?;
            encode(&(), limit)
        }
        "inputs_staged" if matches!(publisher, Publisher::Worker { .. }) => {
            sessions.inputs_staged(metadata(request, limit)?, publisher)?;
            if let Publisher::Worker { peer, job } = publisher {
                observe_result(
                    peer,
                    crate::dist::JobId(job),
                    crate::dist::NativeLifecycleEvent::InputsStaged,
                );
            }
            encode(&(), limit)
        }
        "input_unavailable" if publisher == Publisher::Client => {
            let (ticket, demand) = metadata(request, limit)?;
            sessions.input_unavailable(ticket, request.id(), demand)?;
            encode(&(), limit)
        }
        "status" if publisher == Publisher::Client => {
            let StatusRequest { ticket, preview } = metadata(request, limit)?;
            sessions.check_action_origin(ticket, request.id())?;
            encode(&sessions.status_with_preview(ticket, preview)?, limit)
        }
        "close" => {
            let CloseRequest { ticket, delivery } = metadata(request, limit)?;
            if publisher == Publisher::Client {
                sessions.check_action_origin(ticket, request.id())?;
            }
            if publisher == Publisher::Client
                && let Some(delivery) = delivery
            {
                match sessions.record_client_delivery(ticket, request.id(), delivery) {
                    Ok(Some(receipt)) => {
                        observe_result(
                            receipt.worker,
                            crate::dist::JobId(receipt.job),
                            crate::dist::NativeLifecycleEvent::Delivered(receipt),
                        );
                        trace!(target: "native_placement_replay", "{}", serde_json::json!({
                            "kind": "delivered", "job": receipt.job, "worker": receipt.worker,
                            "requester": receipt.requester,
                            "actual_client_completion_seconds": receipt.elapsed.as_secs_f64(),
                            "staging_nanoseconds": receipt.observation.staging_nanoseconds,
                            "selected_bytes": receipt.observation.selected_bytes,
                            "direct_bytes": receipt.observation.direct_bytes,
                            "local_bytes": receipt.observation.local_bytes,
                            "unique_blobs": receipt.observation.unique_blobs,
                        }));
                    }
                    Ok(None) => {}
                    Err(error) => debug!("native delivery observation rejected: {error:#}"),
                }
            }
            sessions.close(ticket, publisher)?;
            encode(&(), limit)
        }
        "retain_open" if publisher == Publisher::Client => {
            let (): () = metadata(request, limit)?;
            encode(&sessions.open_retention(request.id())?, limit)
        }
        "retain_close" if publisher == Publisher::Client => {
            sessions.close_retention(metadata(request, limit)?, request.id())?;
            encode(&(), limit)
        }
        "blob_sources" | "retain_sources" => {
            let BlobSourceRequest { ticket, blobs } = metadata(request, limit)?;
            let producers = if operation == "retain_sources" {
                ensure!(publisher == Publisher::Client, "retention is client-owned");
                sessions
                    .retained_sources(ticket, request.id(), &blobs)?
                    .into_iter()
                    .map(Some)
                    .collect::<Vec<_>>()
            } else {
                if publisher == Publisher::Client {
                    sessions.check_action_origin(ticket, request.id())?;
                }
                sessions.authorize_blob_sources(ticket, publisher, &blobs)?
            };
            let recipient = BlobRecipient::Node(request.id());
            let plans = blobs
                .into_iter()
                .zip(producers)
                .map(|(blob, producer)| {
                    Ok(BlobSourcePlan {
                        blob,
                        sources: source_plan(blob, recipient, producer)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            encode(&plans, limit)
        }
        "tree_open" if matches!(publisher, Publisher::Worker { .. }) => {
            let OpenTreeRequest { action, tree } = metadata(request, limit)?;
            encode(&sessions.open_tree(tree, publisher, action)?, limit)
        }
        "begin" if matches!(publisher, Publisher::Worker { .. }) => {
            let ManifestRequest { ticket, manifest } = metadata(request, limit)?;
            sessions.begin(ticket, publisher, manifest)?;
            if let Publisher::Worker { peer, job } = publisher {
                observe_result(
                    peer,
                    crate::dist::JobId(job),
                    crate::dist::NativeLifecycleEvent::Negotiated,
                );
            }
            encode(&(), limit)
        }
        "fail" => {
            let ticket = metadata(request, limit)?;
            if publisher == Publisher::Client {
                sessions.check_action_origin(ticket, request.id())?;
            }
            sessions.fail(ticket, publisher)?;
            encode(&(), limit)
        }
        _ => Ok(StatusCode::NOT_FOUND.into_response()),
    }
}

pub(super) fn metadata<T: DeserializeOwned>(request: &Request, limit: usize) -> Result<T> {
    let data = request
        .read_buffered(limit)
        .context("native metadata body")?;
    decode_metadata(&data, limit)
}

fn decode_metadata<T: DeserializeOwned>(data: &[u8], limit: usize) -> Result<T> {
    Ok(sccache_binary_codec::decode(data, u64::try_from(limit)?)?)
}

fn encode<T: Serialize>(value: &T, limit: usize) -> Result<Response> {
    let data = codec().with_limit(u64::try_from(limit)?).serialize(value)?;
    Ok(binary(data))
}

#[cfg(test)]
mod tests;
