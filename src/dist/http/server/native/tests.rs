use crate::build_runtime::wire::BlobSource;
use crate::build_runtime::wire::ReservationControl;
use sccache_cluster_identity::{
    ClusterCa, EnrollmentAuthority, Identity, PeerConfig, PeerCredentials, Registry, Role,
    TlsCredentials,
};
use std::{
    collections::BTreeMap,
    io::{Cursor, Read as _, Seek},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use super::*;
use crate::dist::native::admission::Reservation;
use crate::{
    build_runtime::{
        ActionMode, Artifact, BlobRef, BuildPath, CommandSpec, ContentId, ExecutionRoot,
        ExecutionSpec, OutputSpec, ResultManifest, SessionLimits, TreeManifest, TreeMetadata,
        TreeRecipe, TreeTimestamp,
        wire::{NativeAdmission, NativeStatus, ScheduleReply, WorkerAllocation},
    },
    dist::{JobAuthorizer as _, JobId, ServerId, native::NativeCacheClient},
};

fn action(root: &TreeManifest) -> Result<ExecutionSpec> {
    let id = root.id()?;
    Ok(ExecutionSpec {
        unkeyed_environment: std::collections::BTreeSet::new(),
        incremental_auxiliary: None,
        rust_argument_offset: None,
        incremental_toolchain: Some(ContentId::of(b"test-toolchain")),
        early_outputs: std::collections::BTreeSet::new(),
        compiler_result: None,
        working_inputs: std::collections::BTreeSet::new(),
        scratch: std::collections::BTreeSet::new(),
        platform: ContentId::of(b"test-platform"),
        root: ExecutionRoot::resolve(
            TreeRecipe::union(
                TreeMetadata {
                    mode: 0o755,
                    modified: TreeTimestamp {
                        seconds: 1,
                        nanoseconds: 0,
                    },
                },
                [id],
            ),
            &BTreeMap::from([(id, root)]),
        )?,
        mounts: BTreeMap::new(),
        command: CommandSpec {
            address_space: crate::build_runtime::AddressSpaceLayout::Inherited,
            argv0: None,
            umask: 0o022,
            stdin: None,
            executable: BuildPath::new(b"/bin/tool".to_vec())?,
            arguments: Vec::new(),
            cwd: BuildPath::new(b"/".to_vec())?,
            environment: BTreeMap::new(),
        },
        outputs: BTreeMap::from([(
            "obj".into(),
            OutputSpec {
                path: BuildPath::new(b"/out/obj".to_vec())?,
                required: true,
                kind: sccache_build::OutputKind::File,
            },
        )]),
    })
}

fn limits() -> SessionLimits {
    SessionLimits {
        idle_timeout: Duration::from_secs(30),
        max_sessions: 16,
        max_result_bytes: 32 * 1024 * 1024,
        max_result_blobs: 8,
        max_tree_bytes: 64 * 1024 * 1024,
        max_tree_blobs: 100,
        max_manifest_cache_bytes: 1024 * 1024,
        peer_discovery_timeout: Duration::ZERO,
    }
}

type ObservedPlacementInputs =
    Arc<Mutex<Vec<std::sync::Weak<[Arc<crate::dist::NativeInputBlobs>]>>>>;

#[derive(Default, Clone, Copy)]
enum TreeOfferFault {
    #[default]
    None,
    LoseNext,
    Lost(Ticket),
}

#[derive(Default)]
struct InputCommitFault {
    lose_next_ack: AtomicBool,
    committed_before_ack: AtomicBool,
    uploads: AtomicUsize,
}

struct TestEndpoint {
    url: url::Url,
    scheduler: ServerId,
    scheduler_credential: Arc<TlsCredentials>,
    client: Arc<PeerCredentials>,
    rejected_config: PeerConfig,
    replica_config: PeerConfig,
    second_replica_config: PeerConfig,
    worker: Arc<PeerCredentials>,
    sources: Arc<Mutex<BTreeMap<ContentId, Vec<BlobSource>>>>,
    worker_store: NativeStore,
    owner_leases: Arc<crate::build_runtime::OwnerLeases>,
    catalog_directory: std::path::PathBuf,
    worker_routes: sccache_peer_identity::RouteSet,
    ingress: Arc<crate::build_runtime::TreeIngress>,
    reject_schedule: Arc<std::sync::atomic::AtomicBool>,
    pause_schedule: Arc<FixturePause>,
    allocation_inputs: ObservedPlacementInputs,
    pause_owner: Arc<OwnerPause>,
    maintenance: Arc<MaintenanceGate>,
    maintenance_marker: std::path::PathBuf,
    prefetch_requests: Arc<std::sync::atomic::AtomicUsize>,
    tree_open_fault: Arc<std::sync::atomic::AtomicUsize>,
    tree_offer_fault: Arc<Mutex<TreeOfferFault>>,
    input_commit_fault: Arc<InputCommitFault>,
}
fn make_client(endpoint: &TestEndpoint, token: &str) -> Result<NativeCacheClient> {
    let peer = match token {
        "client-token" => &endpoint.client,
        "worker-token" => &endpoint.worker,
        _ => {
            let token = token.to_owned();
            return NativeCacheClient::new(
                &endpoint.url,
                crate::dist::cluster::PeerTransport::new(crate::dist::cluster::open_peer(
                    endpoint.rejected_config.clone(),
                    &endpoint.url,
                    Role::Node,
                    move || Ok(token.clone()),
                )?),
                Duration::from_secs(10),
                1024 * 1024,
            );
        }
    };
    NativeCacheClient::new(
        &endpoint.url,
        crate::dist::cluster::PeerTransport::new(Arc::clone(peer)),
        Duration::from_secs(10),
        1024 * 1024,
    )
}
impl TestEndpoint {
    fn catalog_file_bytes(&self) -> Result<u64> {
        walkdir::WalkDir::new(&self.catalog_directory)
            .into_iter()
            .try_fold(0_u64, |total, entry| {
                let entry = entry?;
                if entry.file_type().is_file() {
                    Ok(total
                        .checked_add(entry.metadata()?.len())
                        .context("catalog size overflow")?)
                } else {
                    Ok(total)
                }
            })
    }
    fn transport(
        &self,
        peer: &PeerCredentials,
    ) -> Result<sccache_cluster_identity::ClusterHttpClient> {
        let credential = peer.current()?;
        sccache_cluster_identity::ClusterHttpClient::new(
            &credential,
            self.scheduler,
            Role::Scheduler,
            sccache_cluster_identity::endpoint(&self.url)?,
        )
    }
    fn worker_transport(
        &self,
        peer: &PeerCredentials,
    ) -> Result<sccache_cluster_identity::ClusterHttpClient> {
        let credential = peer.current()?;
        sccache_cluster_identity::ClusterHttpClient::new(
            &credential,
            self.worker.current()?.id()?,
            Role::Node,
            self.worker_routes.primary,
        )
    }
}
#[derive(Debug, PartialEq, Eq)]
enum Observation {
    Staged,
    Negotiated,
    Committed(ResultManifest, Duration),
}

type Observations = Mutex<Vec<(ServerId, JobId, Observation)>>;

struct TestOwnerTransport {
    worker: ServerId,
    leases: Arc<crate::build_runtime::OwnerLeases>,
    route: Arc<Mutex<Option<sccache_peer_identity::RouteSet>>>,
    scheduler: Arc<TlsCredentials>,
    pause_owner: Arc<OwnerPause>,
    input_commit_fault: Arc<InputCommitFault>,
}

impl TestOwnerTransport {
    fn transport(&self, worker: ServerId) -> Result<sccache_cluster_identity::ClusterHttpClient> {
        let routes = self
            .route
            .lock()
            .unwrap()
            .clone()
            .context("missing worker route")?;
        sccache_cluster_identity::ClusterHttpClient::new(
            &self.scheduler,
            worker,
            Role::Node,
            routes.primary,
        )
    }

    async fn mesh_lease<R: serde::de::DeserializeOwned>(
        &self,
        worker: ServerId,
        method: u16,
        request: crate::build_runtime::wire::WorkerLeaseControl,
    ) -> Result<R> {
        use crate::build_runtime::wire::LeaseRenewalFailure;
        use sccache_cluster_identity::mesh::{decode, encode};
        let transport = self.transport(worker)?;
        let _link = transport.mesh_link().await?;
        let reply = self
            .scheduler
            .mesh()?
            .call_reliable(
                (worker, Role::Node),
                sccache_cluster_identity::mesh::Lane::Control,
                method,
                encode(&request)?,
                Duration::from_secs(5),
                None,
            )
            .await?;
        decode::<std::result::Result<R, LeaseRenewalFailure>>(&reply)?.map_err(Into::into)
    }
}

impl crate::build_runtime::OwnerLeaseTransport for TestOwnerTransport {
    fn live_workers(&self) -> Result<Vec<ServerId>> {
        Ok(vec![self.worker])
    }
    fn request(
        &self,
        worker: ServerId,
        request: crate::build_runtime::wire::OwnerLeaseRequest,
    ) -> crate::build_runtime::OwnerLeaseFuture<'_> {
        Box::pin(async move {
            use crate::build_runtime::wire::{
                MESH_WORKER_OWNER_LEASE, OwnerLeaseRequest, WorkerLeaseControl,
            };
            ensure!(worker == self.worker, "unknown test worker");
            if matches!(request, OwnerLeaseRequest::ProjectArchives { .. }) {
                let transport = self.transport(worker)?;
                let response = transport
                    .request(
                        http::Method::POST,
                        crate::dist::http::paths::WORKER_ARCHIVE_PROJECTION,
                    )?
                    .header("Content-Type", "application/octet-stream")
                    .body(codec().encode(&request)?)
                    .send()
                    .await?
                    .error_for_status()?;
                return crate::dist::native::decode_response_async(response, 1024 * 1024).await;
            }
            let acquisition = match &request {
                OwnerLeaseRequest::Acquire { group, .. } => Some(*group),
                _ => None,
            };
            let release = match &request {
                OwnerLeaseRequest::Release { group } => Some(*group),
                _ => None,
            };
            let reply = match request {
                OwnerLeaseRequest::Renew { group } => {
                    self.mesh_lease(
                        worker,
                        MESH_WORKER_OWNER_LEASE,
                        WorkerLeaseControl::Renew(group),
                    )
                    .await?
                }
                OwnerLeaseRequest::Release { group } => {
                    self.mesh_lease(
                        worker,
                        MESH_WORKER_OWNER_LEASE,
                        WorkerLeaseControl::Release(group),
                    )
                    .await?
                }
                request => self.leases.handle(request)?,
            };
            if let Some(group) = acquisition
                && self
                    .pause_owner
                    .gate
                    .enabled
                    .load(std::sync::atomic::Ordering::Acquire)
            {
                *self.pause_owner.group.lock().unwrap() = Some(group);
                self.pause_owner.gate.wait().await?;
            }
            if release.is_some() && release == *self.pause_owner.group.lock().unwrap() {
                self.pause_owner
                    .released
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            Ok(reply)
        })
    }
}

impl crate::build_runtime::TreeIngressTransport for TestOwnerTransport {
    fn workers(&self) -> Result<BTreeMap<ServerId, sccache_peer_identity::RouteSet>> {
        Ok(self
            .route
            .lock()
            .unwrap()
            .clone()
            .into_iter()
            .map(|routes| (self.worker, routes))
            .collect())
    }

    fn package_catalog(
        &self,
        _: ServerId,
        _: Arc<crate::build_runtime::PackageCatalogQuery>,
    ) -> crate::build_runtime::PackageCatalogFuture<'_> {
        Box::pin(async { Ok(PackageCatalog::default()) })
    }

    fn ingress(
        &self,
        worker: ServerId,
        request: crate::build_runtime::wire::TreeIngressRequest,
    ) -> crate::build_runtime::TreeIngressFuture<'_> {
        Box::pin(async move {
            use crate::build_runtime::wire::MESH_WORKER_TREE_LEASE;
            ensure!(worker == self.worker, "unknown test ingress worker");
            if let Some(lease) = request.lease_control() {
                return self.mesh_lease(worker, MESH_WORKER_TREE_LEASE, lease).await;
            }
            async {
                let transport = self.transport(worker)?;
                let body = codec().encode(&request)?;
                let lose_ack = matches!(
                    request,
                    crate::build_runtime::wire::TreeIngressRequest::Commit { .. }
                ) && self
                    .input_commit_fault
                    .lose_next_ack
                    .swap(false, Ordering::AcqRel);
                let response = if lose_ack {
                    transport
                        .request(http::Method::POST, "/api/v1/distserver/tree_ingress")?
                        .timeout(Duration::from_secs(5))
                        .header("Content-Type", "application/octet-stream")
                        .header("X-Sccache-Test-Lose-Commit-Ack", "1")
                        .body(body)
                        .send()
                        .await?
                } else {
                    tree_ingress_http(&transport, body).await?
                }
                .error_for_status()?;
                crate::dist::native::decode_response_async(response, 1024 * 1024).await
            }
            .await
            .map_err(crate::dist::native::classify_worker_ingress_error)
        })
    }
}

fn publish_fixture_result(
    store: &NativeStore,
    manifest: &ResultManifest,
    parts: &[(BlobRef, &[u8])],
) -> Result<()> {
    let staged = parts
        .iter()
        .map(|(blob, bytes)| store.stage_expected(*blob, *bytes))
        .collect::<Result<Vec<_>>>()?;
    store.publish(
        &crate::build_runtime::ActionFingerprint {
            schema: "http-worker-fixture".into(),
            components: BTreeMap::new(),
        },
        manifest,
        staged,
        ActionMode::Refresh,
    )?;
    Ok(())
}

struct FixtureIdentity {
    authority: EnrollmentAuthority,
    credential: Arc<TlsCredentials>,
    client_config: PeerConfig,
    worker_config: PeerConfig,
    scheduler: ServerId,
    worker: ServerId,
}

fn fixture_identity(directory: &std::path::Path) -> Result<FixtureIdentity> {
    let cluster = directory.join("cluster");
    std::fs::create_dir_all(&cluster)?;
    let authority = EnrollmentAuthority::new(
        ClusterCa::open(&cluster.join("ca-key.pem"))?,
        Registry::initialize(&cluster.join("registry.bin"))?,
        7,
    )?;
    let identity = Identity::open(&cluster.join("key.pem"))?;
    let scheduler = identity.id()?;
    let leaf = authority.scheduler_certificate(&identity)?;
    let ca_certificate = cluster.join("ca.pem");
    sccache_cluster_identity::publish_trust_anchor(authority.certificate(), &ca_certificate)?;
    let credential = Arc::new(TlsCredentials::new(
        identity,
        leaf,
        authority.certificate().clone(),
        Role::Scheduler,
    )?);
    let client_config = PeerConfig {
        directory: cluster.join("client"),
        ca_certificate,
        scheduler_id: scheduler,
    };
    let worker_config = PeerConfig {
        directory: cluster.join("worker"),
        ..client_config.clone()
    };
    let worker = sccache_cluster_identity::open_identity(&worker_config)?.id()?;
    Ok(FixtureIdentity {
        authority,
        credential,
        client_config,
        worker_config,
        scheduler,
        worker,
    })
}

#[derive(Default)]
struct FixturePause {
    enabled: std::sync::atomic::AtomicBool,
    entered: std::sync::atomic::AtomicBool,
    release: tokio::sync::Notify,
}

impl FixturePause {
    async fn wait(&self) -> Result<()> {
        use std::sync::atomic::Ordering;
        if self.enabled.load(Ordering::Acquire) {
            self.entered.store(true, Ordering::Release);
            tokio::time::timeout(Duration::from_secs(10), self.release.notified()).await?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct OwnerPause {
    gate: FixturePause,
    group: Mutex<Option<Ticket>>,
    released: std::sync::atomic::AtomicBool,
}

struct FixtureWorkerState {
    id: ServerId,
    route: Arc<Mutex<Option<sccache_peer_identity::RouteSet>>>,
    store: NativeStore,
    leases: Arc<crate::build_runtime::OwnerLeases>,
    ingress: Arc<crate::build_runtime::TreeIngress>,
    authorizer: Arc<super::super::JWTJobAuthorizer>,
    reject_schedule: Arc<std::sync::atomic::AtomicBool>,
    pause_schedule: Arc<FixturePause>,
    allocation_inputs: ObservedPlacementInputs,
    pause_owner: Arc<OwnerPause>,
    prefetch_requests: Arc<std::sync::atomic::AtomicUsize>,
    tree_open_fault: Arc<std::sync::atomic::AtomicUsize>,
    tree_offer_fault: Arc<Mutex<TreeOfferFault>>,
    input_commit_fault: Arc<InputCommitFault>,
}

fn fixture_worker_router(state: &FixtureWorkerState) -> Router {
    let worker_store = state.store.clone();
    let leases = Arc::clone(&state.leases);
    let projection_leases = Arc::clone(&state.leases);
    let authorizer = Arc::clone(&state.authorizer);
    let control = Arc::clone(&state.ingress);
    let upload = Arc::clone(&state.ingress);
    let commit_fault = Arc::clone(&state.input_commit_fault);
    let upload_fault = Arc::clone(&state.input_commit_fault);
    routes(
        Router::new()
            .route(
                "/api/v3/distserver/native_blob",
                super::super::cluster_http::route(
                    MethodFilter::POST,
                    AdmissionClass::Bulk,
                    |()| Some(40),
                    move |(): &(), request| {
                        serve_peer_blob(request, &*authorizer, None, |blob| {
                            if let Some((file, encoding)) =
                                worker_store.open_available_physical(blob)?
                            {
                                return Ok(Some(crate::dist::WorkerBlobSource::Physical(
                                    file, encoding,
                                )));
                            }
                            Ok(leases.open_projected(blob)?.map(|reader| {
                                crate::dist::WorkerBlobSource::Logical(Box::new(reader))
                            }))
                        })
                        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
                    },
                ),
            )
            .route(
                crate::dist::http::paths::WORKER_ARCHIVE_PROJECTION,
                super::super::cluster_http::route(
                    MethodFilter::POST,
                    AdmissionClass::Bulk,
                    |()| Some(1024 * 1024),
                    move |(): &(), request| {
                        owner_projection_response(request, 1024 * 1024, |operation| {
                            projection_leases.handle(operation)
                        })
                    },
                ),
            )
            .route(
                "/api/v1/distserver/tree_ingress",
                async_route(
                    MethodFilter::POST,
                    AdmissionClass::Metadata,
                    move |_: Arc<()>, request| {
                        let control = Arc::clone(&control);
                        let fault = Arc::clone(&commit_fault);
                        let lose_ack =
                            request.header("X-Sccache-Test-Lose-Commit-Ack") == Some("1");
                        async move {
                            let response =
                                worker_ingress_control(request, control, 1024 * 1024).await;
                            if lose_ack && response.status().is_success() {
                                // The receiving worker really committed the tree
                                // before its acknowledgement is delayed past
                                // the scheduler's test transport deadline.
                                fault.committed_before_ack.store(true, Ordering::Release);
                                tokio::time::sleep(Duration::from_secs(6)).await;
                            }
                            response
                        }
                    },
                ),
            )
            .route(
                "/api/v1/distserver/tree_upload",
                async_route(
                    MethodFilter::POST,
                    AdmissionClass::Bulk,
                    move |_: Arc<()>, request| {
                        upload_fault.uploads.fetch_add(1, Ordering::Relaxed);
                        worker_ingress_upload(request, Arc::clone(&upload), None)
                    },
                ),
            ),
        (),
    )
}

fn fixture_worker_state(
    directory: &std::path::Path,
    worker: ServerId,
    credential: &Arc<TlsCredentials>,
) -> Result<(FixtureWorkerState, Arc<NativeSessions>)> {
    let worker_store = NativeStore::open(&directory.join("worker-cas"))?;
    let worker_route = Arc::new(Mutex::new(None::<sccache_peer_identity::RouteSet>));
    let ingress = Arc::new(crate::build_runtime::TreeIngress::new(
        worker_store.clone(),
        crate::build_runtime::TreeIngressLimits {
            idle_timeout: Duration::from_secs(60),
            metadata_bytes: 1024 * 1024,
            concurrent_uploads: 4,
            uploads_per_tree: 2,
        },
    )?);
    let pause_owner = Arc::<OwnerPause>::default();
    let input_commit_fault = Arc::<InputCommitFault>::default();
    let leases = Arc::new(crate::build_runtime::OwnerLeases::new(
        worker_store.clone(),
        Duration::from_secs(60),
        1024 * 1024,
    )?);
    let transport = Arc::new(TestOwnerTransport {
        worker,
        route: Arc::clone(&worker_route),
        scheduler: Arc::clone(credential),
        pause_owner: Arc::clone(&pause_owner),
        input_commit_fault: Arc::clone(&input_commit_fault),
        leases: Arc::clone(&leases),
    });
    let results = crate::build_runtime::OwnerResults::new(
        crate::build_runtime::ResultCatalog::open(
            &directory.join("result-catalog"),
            11,
            1024 * 1024,
        )?,
        transport.clone(),
        Duration::ZERO,
        2,
    )?;
    let sessions = Arc::new(NativeSessions::new(results, transport, limits())?);
    let authorizer: Arc<super::super::JWTJobAuthorizer> =
        Arc::from(super::super::JWTJobAuthorizer::boxed(
            &[7; super::super::JWT_KEY_LENGTH],
            &crate::dist::ServerNonce(1),
        )?);
    Ok((
        FixtureWorkerState {
            id: worker,
            route: worker_route,
            store: worker_store,
            leases,
            ingress,
            authorizer,
            reject_schedule: Arc::default(),
            pause_schedule: Arc::default(),
            allocation_inputs: Arc::default(),
            pause_owner,
            prefetch_requests: Arc::default(),
            tree_open_fault: Arc::default(),
            tree_offer_fault: Arc::default(),
            input_commit_fault,
        },
        sessions,
    ))
}

fn fixture_enrollment(
    authority: EnrollmentAuthority,
    worker: ServerId,
    replica_ids: [ServerId; 2],
) -> Arc<SchedulerEnrollment> {
    Arc::new(SchedulerEnrollment::new(
        authority,
        move |role, id, _, token| match role {
            Role::Node => {
                token == "client-token"
                    || (id == worker && token == "worker-token")
                    || (replica_ids.contains(&id) && token == "replica-token")
            }
            Role::Scheduler => false,
        },
    ))
}

fn fixture_replica_config(worker: &PeerConfig, name: &str) -> Result<(PeerConfig, ServerId)> {
    let config = PeerConfig {
        directory: worker.directory.with_file_name(name),
        ..worker.clone()
    };
    let id = sccache_cluster_identity::open_identity(&config)?.id()?;
    Ok((config, id))
}

struct FixtureWorkerListener {
    listener: Listener,
    services: [sccache_cluster_identity::mesh::ServiceRegistration; 2],
}
impl FixtureWorkerListener {
    fn local_addr(&self) -> Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }
    fn run_until(self, stop: tokio::sync::oneshot::Receiver<()>) -> Result<()> {
        let Self {
            listener,
            services: _services,
        } = self;
        listener.run_until(stop)
    }
}

fn fixture_worker_listener(
    worker: &PeerCredentials,
    scheduler: ServerId,
    worker_state: &FixtureWorkerState,
) -> Result<FixtureWorkerListener> {
    let worker_credential = worker.current()?;
    let tls = Arc::new(ClusterListener::new(&worker_credential)?);
    let leases = Arc::clone(&worker_state.leases);
    let services = lease_control::register_worker(
        tls.mesh(),
        Arc::clone(&worker_state.ingress),
        move |request| leases.handle(request),
    )?;
    let revocations = Arc::new(super::super::cluster_http::Revocations::default());
    revocations.update(
        [0; 16],
        &tokio_util::sync::CancellationToken::new(),
        Vec::new(),
    );
    let listener = Listener::bind(
        "127.0.0.1:0".parse()?,
        tls,
        ListenerRole::Worker {
            scheduler,
            revocations,
        },
        4,
        fixture_worker_router(worker_state),
    )?;
    Ok(FixtureWorkerListener { listener, services })
}

fn with_native_service(
    operation: impl FnOnce(&TestEndpoint, &NativeSessions, &NetworkMeter, &Observations) -> Result<()>,
) -> Result<()> {
    with_native_service_timeout(sccache_timing::timeouts().scheduler_allocation(), operation)
}

fn with_native_service_timeout(
    allocation_timeout: Duration,
    operation: impl FnOnce(&TestEndpoint, &NativeSessions, &NetworkMeter, &Observations) -> Result<()>,
) -> Result<()> {
    let directory = tempfile::tempdir()?;
    let FixtureIdentity {
        authority,
        credential,
        client_config,
        worker_config,
        scheduler,
        worker,
    } = fixture_identity(directory.path())?;
    let (replica_config, replica_id) = fixture_replica_config(&worker_config, "replica")?;
    let (second_replica_config, second_replica_id) =
        fixture_replica_config(&worker_config, "replica2")?;
    let tls = Arc::new(ClusterListener::new(&credential)?);
    let (worker_state, sessions) = fixture_worker_state(directory.path(), worker, &credential)?;
    let enrollment = fixture_enrollment(authority, worker, [replica_id, second_replica_id]);
    let network = Arc::new(NetworkMeter::default());
    let observations = Arc::new(Observations::default());
    let sources = Arc::new(Mutex::new(BTreeMap::<ContentId, Vec<BlobSource>>::new()));
    let maintenance_marker = directory.path().join("maintenance");
    let maintenance = MaintenanceGate::new(
        Arc::clone(&sessions),
        Some(maintenance_marker.clone()),
        || Ok(0),
        |_| {},
    );
    let observer = fixture_result_observer(Arc::clone(&observations));
    let _watch_registrations = register_native_watches(&tls, &sessions, &observer, &maintenance)?;
    let server = Listener::bind(
        "127.0.0.1:0".parse()?,
        tls,
        ListenerRole::Scheduler(enrollment),
        4,
        maintenance.protect(fixture_native_router(
            &sessions,
            &network,
            &observations,
            &sources,
            &worker_state,
            allocation_timeout,
        )),
    )?;
    let url = url::Url::parse(&format!("https://{}/", server.local_addr()?))?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let handle = thread::spawn(move || server.run_until(stopped));
    let outcome = (|| {
        let rejected_config = PeerConfig {
            directory: client_config.directory.with_file_name("rejected"),
            ..client_config.clone()
        };
        let client = crate::dist::cluster::open_peer(client_config, &url, Role::Node, || {
            Ok("client-token".into())
        })?;
        let worker = crate::dist::cluster::open_peer(worker_config, &url, Role::Node, || {
            Ok("worker-token".into())
        })?;
        let peer = fixture_worker_listener(&worker, scheduler, &worker_state)?;
        let worker_routes = sccache_peer_identity::RouteSet::new(peer.local_addr()?, []);
        *worker_state.route.lock().unwrap() = Some(worker_routes.clone());
        let (stop_peer, stopped_peer) = tokio::sync::oneshot::channel();
        let peer_handle = thread::spawn(move || peer.run_until(stopped_peer));
        let endpoint = TestEndpoint {
            url,
            scheduler,
            scheduler_credential: credential,
            client,
            rejected_config,
            replica_config,
            second_replica_config,
            worker,
            sources,
            worker_store: worker_state.store,
            owner_leases: worker_state.leases,
            catalog_directory: directory.path().join("result-catalog"),
            worker_routes,
            ingress: worker_state.ingress,
            reject_schedule: worker_state.reject_schedule,
            pause_schedule: worker_state.pause_schedule,
            allocation_inputs: worker_state.allocation_inputs,
            pause_owner: worker_state.pause_owner,
            maintenance: Arc::clone(&maintenance),
            maintenance_marker,
            prefetch_requests: worker_state.prefetch_requests,
            tree_open_fault: worker_state.tree_open_fault,
            tree_offer_fault: worker_state.tree_offer_fault,
            input_commit_fault: worker_state.input_commit_fault,
        };
        let outcome = operation(&endpoint, &sessions, &network, &observations);
        drop(endpoint);
        let _ = stop_peer.send(());
        peer_handle
            .join()
            .map_err(|_| anyhow::anyhow!("worker peer test listener panicked"))??;
        outcome
    })();
    drop(maintenance);
    let _ = stop.send(());
    handle
        .join()
        .map_err(|_| anyhow::anyhow!("native HTTPS test server panicked"))??;
    outcome
}

fn fixture_source_plan(
    sources: &Arc<Mutex<BTreeMap<ContentId, Vec<BlobSource>>>>,
    worker_state: &FixtureWorkerState,
) -> Arc<SourcePlanner<'static>> {
    let worker = worker_state.id;
    let sources = Arc::clone(sources);
    let worker_route = Arc::clone(&worker_state.route);
    let worker_store = worker_state.store.clone();
    let authorizer = Arc::clone(&worker_state.authorizer);
    Arc::new(move |requested, recipient| {
        requested
            .iter()
            .map(|&(blob, producer)| {
                let known = sources.lock().unwrap().get(&blob.id).cloned();
                let sources = if let Some(sources) = known {
                    sources
                } else if producer != Some(worker)
                    && worker_store.open_available_physical(blob)?.is_none()
                {
                    Vec::new()
                } else {
                    let routes = worker_route.lock().unwrap().clone();
                    if let Some(routes) = routes {
                        vec![BlobSource {
                            peer: worker,
                            routes,
                            token: authorizer.generate_blob_token(blob, recipient)?,
                        }]
                    } else {
                        Vec::new()
                    }
                };
                Ok(BlobSourcePlan { blob, sources })
            })
            .collect()
    })
}

fn fixture_allocation(worker: ServerId, reject: bool) -> ScheduleReply {
    if reject {
        ScheduleReply::Unavailable {
            message: "fixture allocation refused".into(),
        }
    } else {
        ScheduleReply::Assigned(WorkerAllocation {
            worker_name: Some("fixture-worker".into()),
            peer: worker,
            routes: sccache_peer_identity::RouteSet::new("127.0.0.1:10501".parse().unwrap(), []),
            job: 42,
            auth: "allocation-proof".into(),
        })
    }
}

fn fixture_result_observer(observations: Arc<Observations>) -> Arc<ResultObserver<'static>> {
    Arc::new(move |server, job, event| {
        let result = match event {
            crate::dist::NativeLifecycleEvent::Delivered(_)
            | crate::dist::NativeLifecycleEvent::Renewed => return,
            crate::dist::NativeLifecycleEvent::InputsStaged => Observation::Staged,
            crate::dist::NativeLifecycleEvent::Negotiated => Observation::Negotiated,
            crate::dist::NativeLifecycleEvent::Committed {
                manifest,
                retained_after_begin,
                ..
            } => Observation::Committed(manifest.clone(), retained_after_begin),
        };
        observations.lock().unwrap().push((server, job, result));
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "configure the complete fixture transport and its paired control endpoints"
)]
fn fixture_native_router(
    sessions: &Arc<NativeSessions>,
    network: &Arc<NetworkMeter>,
    observations: &Arc<Observations>,
    sources: &Arc<Mutex<BTreeMap<ContentId, Vec<BlobSource>>>>,
    worker_state: &FixtureWorkerState,
    allocation_timeout: Duration,
) -> Router {
    let worker = worker_state.id;
    let sessions = Arc::clone(sessions);
    let network = Arc::clone(network);
    let observations = Arc::clone(observations);
    let reject_schedule = Arc::clone(&worker_state.reject_schedule);
    let pause_schedule = Arc::clone(&worker_state.pause_schedule);
    let allocation_inputs = Arc::clone(&worker_state.allocation_inputs);
    let schedule_sessions = Arc::clone(&sessions);
    let schedule_network = Arc::clone(&network);
    let quote_sessions = Arc::clone(&sessions);
    let quote_network = Arc::clone(&network);
    let observe_result = fixture_result_observer(observations);
    let source_plan = fixture_source_plan(sources, worker_state);
    let prefetch_requests = Arc::clone(&worker_state.prefetch_requests);
    let tree_open_fault = Arc::clone(&worker_state.tree_open_fault);
    let commit_routes = CommitRoutes {
        sessions: Arc::clone(&sessions),
        worker_name: Arc::new(move |peer| (peer == worker).then(|| "fixture-worker".into())),
        observe_result: Arc::clone(&observe_result),
        source_plan: Arc::clone(&source_plan),
        replicate: None,
    };
    let router = native_router(
        move |request, role, operation| {
            if operation == "input_prefetch" {
                prefetch_requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let fault = if operation == "tree_open" {
                tree_open_fault.swap(0, std::sync::atomic::Ordering::AcqRel)
            } else {
                0
            };
            let response = respond(
                request,
                role,
                operation,
                NativeServices {
                    sessions: &sessions,
                    source_plan: source_plan.as_ref(),
                    observe_result: observe_result.as_ref(),
                },
                // The ticket fits, but its nonempty manifest cannot be encoded.
                if fault == 2 { 32 } else { 1024 * 1024 },
            );
            if fault == 1 && response.status().is_success() {
                // Lose the response after the real scheduler has opened it.
                StatusCode::GATEWAY_TIMEOUT.into_response()
            } else {
                response
            }
        },
        move |request| {
            let reject = reject_schedule.load(std::sync::atomic::Ordering::Acquire);
            let pause = Arc::clone(&pause_schedule);
            let inputs = Arc::clone(&allocation_inputs);
            schedule_response(
                request,
                Arc::clone(&schedule_sessions),
                Arc::clone(&schedule_network),
                Arc::new(move |assignment: crate::dist::NativeAssignment, _, _| {
                    inputs
                        .lock()
                        .unwrap()
                        .push(Arc::downgrade(assignment.input_closure.shared_trees()));
                    let pause = Arc::clone(&pause);
                    async move {
                        pause.wait().await?;
                        Ok(fixture_allocation(worker, reject))
                    }
                }),
                Arc::new(|assignment| {
                    Ok(Arc::new(
                        assignment
                            .input_closure
                            .iter()
                            .map(|(&id, &size)| (id, size))
                            .collect(),
                    ))
                }),
                1024 * 1024,
                allocation_timeout,
            )
        },
        move |request| {
            quote_response(
                request,
                Arc::clone(&quote_sessions),
                Arc::clone(&quote_network),
                Arc::new(|_, _, _, witness, _| {
                    Ok(Some(RecomputeQuote {
                        worker: crate::dist::ServerId::from_digest([9; 32]),
                        witness,
                        completion: Duration::from_secs(1),
                        cost: Duration::from_secs(2),
                    }))
                }),
                Arc::new(|assignment| {
                    Ok(Arc::new(
                        assignment
                            .input_closure
                            .iter()
                            .map(|(&id, &size)| (id, size))
                            .collect(),
                    ))
                }),
                1024 * 1024,
            )
        },
        &commit_routes,
        1024 * 1024,
    );
    drop(commit_routes);
    inject_tree_offer_fault(router, worker_state)
}

fn inject_tree_offer_fault(router: Router, worker_state: &FixtureWorkerState) -> Router {
    let tree_offer_fault = Arc::clone(&worker_state.tree_offer_fault);
    let fault_ingress = Arc::clone(&worker_state.ingress);
    let fault_store = worker_state.store.clone();
    router.layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let fault = Arc::clone(&tree_offer_fault);
            let ingress = Arc::clone(&fault_ingress);
            let store = fault_store.clone();
            async move {
                let lose = request.uri().path() == "/api/v5/native/client/tree_offer"
                    && matches!(*fault.lock().unwrap(), TreeOfferFault::LoseNext);
                let response = next.run(request).await;
                if !lose || !response.status().is_success() {
                    return response;
                }
                let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let offer: crate::build_runtime::wire::RoutedTreeOffer =
                    decode_metadata(&body, 1024 * 1024).unwrap();
                // Fault is injected after real worker registration and pinning.
                assert_eq!(ingress.refresh(offer.ticket).unwrap().id, offer.id);
                assert_eq!(
                    store.evict_tree(offer.id).unwrap(),
                    crate::build_runtime::Eviction::Pinned
                );
                *fault.lock().unwrap() = TreeOfferFault::Lost(offer.ticket);
                StatusCode::GATEWAY_TIMEOUT.into_response()
            }
        },
    ))
}

#[test]
fn maintenance_waits_for_retention_admissions_and_tree_offers_then_fences_new_requests()
-> Result<()> {
    use crate::build_runtime::wire::Ticket;
    with_native_service(|endpoint, _, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let left = client.open_retention()?;
        let right = client.open_retention()?;
        let transport = endpoint.transport(&endpoint.client)?;
        let runtime = crate::http_client::io_runtime()?;
        let control = |operation: &str, body: Vec<u8>| -> Result<wreq::Response> {
            Ok(runtime.block_on(
                transport
                    .request(
                        http::Method::POST,
                        &format!("/api/v5/native/client/{operation}"),
                    )?
                    .header("Content-Type", "application/octet-stream")
                    .body(body)
                    .timeout(Duration::from_secs(5))
                    .send(),
            )?)
        };
        // There are no scheduled jobs. Both build owners must nevertheless
        // prevent the maintenance fence from closing between compiler actions.
        std::fs::write(&endpoint.maintenance_marker, b"")?;
        let pending = endpoint.maintenance.status()?;
        assert!(pending.requested && !pending.ready && !pending.frozen);
        assert_eq!(pending.build_retention_groups, 2);
        client.close_retention(left)?;
        assert_eq!(
            client.renew_retention(right)?.valid_for,
            limits().idle_timeout
        );
        assert_eq!(endpoint.maintenance.status()?.build_retention_groups, 1);

        // A still-admitted build can start subsequent native work while
        // maintenance is pending. The fence does not reject its allocations.
        let reservation = Reservation::open(&client, Duration::from_secs(2))?;
        let tree = TreeManifest {
            root: bulk_upload_fixture_metadata(),
            entries: BTreeMap::new(),
        };
        let offer = client.offer_tree(&tree)?;
        client.commit_tree(offer.ticket)?;
        client.close_retention(right)?;
        let pending = endpoint.maintenance.status()?;
        assert!(!pending.ready);
        assert_eq!(pending.build_retention_groups, 0);
        assert_eq!(pending.actions_and_admissions, 1);
        assert_eq!(pending.tree_offers, 1);

        drop(reservation);
        assert!(!endpoint.maintenance.status()?.ready);
        client.close_tree(offer.ticket)?;
        let ready = endpoint.maintenance.status()?;
        assert!(ready.requested && ready.frozen && ready.ready);
        assert_eq!(ready.native_requests, 0);
        for operation in [
            ReservationControl::OpenRetention,
            ReservationControl::OpenAdmission,
            ReservationControl::OpenTreeOffer,
        ] {
            let result =
                runtime.block_on(client.reservation_control(operation, Duration::from_secs(2)));
            assert!(result.is_err_and(|error| error.is::<NativeServiceBusy>()));
        }
        assert_eq!(
            control("tree_offer", codec().encode(&tree)?)?.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        std::fs::remove_file(&endpoint.maintenance_marker)?;
        // A new request also observes removal without a status poll.
        let reopened: Ticket = client.open_retention()?;
        client.close_retention(reopened)?;
        let running = endpoint.maintenance.status()?;
        assert!(!running.requested && !running.frozen && !running.ready);
        Ok(())
    })
}

fn incremental_http_fixture_identity(
    root: &TreeManifest,
) -> Result<crate::build_runtime::IncrementalIdentity> {
    let mut spec = action(root)?;
    spec.command.executable = BuildPath::new(b"/rust/bin/rustc".to_vec())?;
    spec.rust_argument_offset = Some(0);
    spec.command.arguments = vec![
        crate::build_runtime::RUST_INCREMENTAL_ARGUMENT
            .as_bytes()
            .to_vec(),
        b"--crate-name".to_vec(),
        b"incremental_fixture".to_vec(),
        b"lib.rs".to_vec(),
    ];
    spec.action_request()?
        .incremental
        .context("missing incremental identity")
}

async fn tree_ingress_http(
    transport: &sccache_cluster_identity::ClusterHttpClient,
    body: Vec<u8>,
) -> Result<wreq::Response> {
    transport
        .request(http::Method::POST, "/api/v1/distserver/tree_ingress")?
        .header("Content-Type", "application/octet-stream")
        .body(body)
        .send()
        .await
        .map_err(Into::into)
}

async fn assert_tree_leases_mesh_only(
    endpoint: &TestEndpoint,
    transport: &sccache_cluster_identity::ClusterHttpClient,
    root: TreeManifest,
) -> Result<()> {
    use crate::build_runtime::wire::{
        LeaseRenewalFailure, MESH_WORKER_TREE_LEASE, Ticket, TreeIngressReply, TreeIngressRequest,
        WorkerLeaseControl,
    };
    use sccache_cluster_identity::mesh::{decode, encode};

    // Use an active ticket so an accidental HTTP renewal or release
    // would succeed at the service instead of failing on missing state.
    let ticket = Ticket([42; 32]);
    endpoint
        .ingress
        .offer(ticket, endpoint.client.current()?.id()?, root)?;
    let _link = transport.mesh_link().await?;
    let mesh = endpoint.scheduler_credential.mesh()?;
    let worker = endpoint.worker.current()?.id()?;
    for (request, mesh_request) in [
        (
            TreeIngressRequest::Renew { ticket },
            WorkerLeaseControl::Renew(ticket),
        ),
        (
            TreeIngressRequest::Release { ticket },
            WorkerLeaseControl::Release(ticket),
        ),
    ] {
        let rejected = tree_ingress_http(transport, codec().encode(&request)?).await?;
        assert_eq!(rejected.status(), StatusCode::CONFLICT);
        endpoint.ingress.refresh(ticket)?;
        let reply = mesh
            .call_reliable(
                (worker, Role::Node),
                sccache_cluster_identity::mesh::Lane::Control,
                MESH_WORKER_TREE_LEASE,
                encode(&mesh_request)?,
                Duration::from_secs(5),
                None,
            )
            .await?;
        let actual = decode::<std::result::Result<TreeIngressReply, LeaseRenewalFailure>>(&reply)??;
        match mesh_request {
            WorkerLeaseControl::Renew(_) => {
                assert!(matches!(actual, TreeIngressReply::Renewed(_)));
                endpoint.ingress.refresh(ticket)?;
            }
            WorkerLeaseControl::Release(_) => {
                assert_eq!(actual, TreeIngressReply::Released);
                assert!(endpoint.ingress.refresh(ticket).is_err());
            }
        }
    }
    Ok(())
}

#[test]
fn scheduler_incremental_metadata_uses_http_but_tree_leases_do_not() -> Result<()> {
    use crate::build_runtime::wire::{TreeIngressReply, TreeIngressRequest};
    with_native_service(|endpoint, _, _, _| {
        let transport = sccache_cluster_identity::ClusterHttpClient::new(
            &endpoint.scheduler_credential,
            endpoint.worker.current()?.id()?,
            Role::Node,
            endpoint.worker_routes.primary,
        )?;
        let node = endpoint.worker_transport(&endpoint.client)?;
        let runtime = crate::http_client::io_runtime()?;
        runtime.block_on(async {
            let root = TreeManifest {
                root: bulk_upload_fixture_metadata(),
                entries: BTreeMap::new(),
            };
            let identity = incremental_http_fixture_identity(&root)?;
            let family = identity.family();
            #[cfg(target_os = "linux")]
            let (successor, head, notice, retired) = {
                let snapshot = tempfile::tempdir()?;
                std::fs::write(
                    snapshot.path().join("query-cache"),
                    b"incremental work product",
                )?;
                let store = &endpoint.worker_store;
                let tree = store.capture_tree(snapshot.path())?;
                let manifest = Arc::new(tree.manifest().clone());
                let notice = store
                    .publish_incremental(identity, store.begin_incremental()?, tree, Vec::new())?
                    .context("missing publication notice")?;
                (notice.successor, Some(manifest), Some(notice), true)
            };
            #[cfg(not(target_os = "linux"))]
            let (successor, head, notice, retired) = (
                crate::build_runtime::IncrementalHead {
                    incarnation: [0; 16],
                    tree: root.id()?,
                    generation: 1,
                },
                None,
                None,
                false,
            );
            let stamp = retired.then_some(successor);
            for (request, expected) in [
                (
                    TreeIngressRequest::IncrementalHead(identity),
                    TreeIngressReply::IncrementalHead(head),
                ),
                (
                    TreeIngressRequest::IncrementalStamp(family),
                    TreeIngressReply::IncrementalStamp(stamp),
                ),
                (
                    TreeIngressRequest::IncrementalAnnouncement,
                    TreeIngressReply::IncrementalAnnouncement(notice),
                ),
                (
                    TreeIngressRequest::IncrementalAnnounced { family, successor },
                    TreeIngressReply::IncrementalAnnounced,
                ),
                (
                    TreeIngressRequest::IncrementalRetire {
                        family,
                        expected: successor,
                    },
                    TreeIngressReply::IncrementalRetired(retired),
                ),
            ] {
                let body = codec().encode(&request)?;
                let rejected = tree_ingress_http(&node, body.clone()).await?;
                assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
                let response = tree_ingress_http(&transport, body)
                    .await?
                    .error_for_status()?;
                let actual: TreeIngressReply =
                    crate::dist::native::decode_response_async(response, 1024 * 1024).await?;
                assert_eq!(actual, expected);
                #[cfg(target_os = "linux")]
                if matches!(request, TreeIngressRequest::IncrementalAnnounced { .. }) {
                    assert!(endpoint.worker_store.incremental_announcement()?.is_none());
                    assert_eq!(endpoint.worker_store.incremental_head(family)?, stamp);
                }
            }
            #[cfg(target_os = "linux")]
            {
                assert!(endpoint.worker_store.incremental_announcement()?.is_none());
                assert!(endpoint.worker_store.incremental_head(family)?.is_none());
            }
            assert_tree_leases_mesh_only(endpoint, &transport, root).await?;
            Ok(())
        })
    })
}

#[test]
fn renewal_replies_advertise_lifetime_and_distinguish_lease_rejection() -> Result<()> {
    use crate::build_runtime::wire::{LeaseRenewalFailure, Ticket};
    with_native_service(|endpoint, _, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let worker = make_client(endpoint, "worker-token")?.for_worker(JobId(1));
        let other_node = make_client(endpoint, "worker-token")?;
        let own_group = other_node.open_retention()?;
        assert!(client.renew_retention(own_group).is_err());
        other_node.renew_retention(own_group)?;
        other_node.close_retention(own_group)?;
        let group = client.open_retention()?;
        assert_eq!(
            client.renew_retention(group)?.valid_for,
            limits().idle_timeout
        );
        assert_eq!(
            worker
                .renew_retention(group)
                .unwrap_err()
                .downcast_ref::<LeaseRenewalFailure>(),
            Some(&LeaseRenewalFailure::Unauthorized)
        );
        let peer = endpoint.worker_transport(&endpoint.client)?;
        let runtime = crate::http_client::io_runtime()?;
        runtime.block_on(async {
            use crate::build_runtime::wire::{
                MESH_WORKER_OWNER_LEASE, MESH_WORKER_TREE_LEASE, OwnerLeaseReply, TreeIngressReply,
                WorkerLeaseControl,
            };
            use sccache_cluster_identity::mesh::{decode, encode};
            let _link = peer.mesh_link().await?;
            let mesh = endpoint.client.current()?.mesh()?;
            let worker = endpoint.worker.current()?.id()?;
            let payload = encode(&WorkerLeaseControl::Release(group))?;
            let response = mesh
                .call_reliable(
                    (worker, Role::Node),
                    sccache_cluster_identity::mesh::Lane::Control,
                    MESH_WORKER_OWNER_LEASE,
                    payload.clone(),
                    Duration::from_secs(5),
                    None,
                )
                .await?;
            assert_eq!(
                decode::<std::result::Result<OwnerLeaseReply, LeaseRenewalFailure>>(&response)?,
                Err(LeaseRenewalFailure::Unauthorized)
            );
            let response = mesh
                .call_reliable(
                    (worker, Role::Node),
                    sccache_cluster_identity::mesh::Lane::Control,
                    MESH_WORKER_TREE_LEASE,
                    payload,
                    Duration::from_secs(5),
                    None,
                )
                .await?;
            assert_eq!(
                decode::<std::result::Result<TreeIngressReply, LeaseRenewalFailure>>(&response)?,
                Err(LeaseRenewalFailure::Unauthorized)
            );
            Ok::<_, anyhow::Error>(())
        })?;
        client.close_retention(group)?;
        assert_eq!(
            client
                .renew_retention(group)
                .unwrap_err()
                .downcast_ref::<LeaseRenewalFailure>(),
            Some(&LeaseRenewalFailure::Expired)
        );
        assert_eq!(
            client
                .renew(Ticket([0; 32]))
                .unwrap_err()
                .downcast_ref::<LeaseRenewalFailure>(),
            Some(&LeaseRenewalFailure::Expired)
        );
        Ok(())
    })
}

#[test]
fn metadata_refusals_preserve_status_through_native_response() {
    for operation in ["admit", "tree_close"] {
        for (error, expected) in [
            (BoundedReadError::TooLarge, StatusCode::PAYLOAD_TOO_LARGE),
            (
                BoundedReadError::Io(std::io::ErrorKind::TimedOut.into()),
                StatusCode::REQUEST_TIMEOUT,
            ),
            (BoundedReadError::AlreadyExtracted, StatusCode::BAD_REQUEST),
        ] {
            let error = anyhow::Error::from(error).context("metadata body");
            assert_eq!(native_response(operation, Err(error)).status(), expected);
        }
    }
}

#[test]
fn native_response_preserves_local_failure_over_retryable_context() {
    use crate::build_runtime::{BlobDestinationError, LocalUploadError};
    let error = anyhow::Error::new(NativeServiceBusy).context(BlobDestinationError);
    assert_eq!(
        native_response("tree_upload", Err(error)).status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let error = anyhow::Error::new(NativeInputRejected).context(LocalUploadError);
    assert_eq!(
        native_response("tree_upload", Err(error)).status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

fn verify_compressed_download(
    client: &NativeCacheClient,
    ticket: crate::build_runtime::wire::Ticket,
    blob: BlobRef,
    bytes: &[u8],
) -> Result<()> {
    let plans = client.source_plans(ticket, &[blob]);
    let plan = plans.get(&blob.id).context("missing result source")?;
    let decoded = client
        .try_peer_blob(plan, |reader, encoding| {
            assert_eq!(encoding, BlobEncoding::ZstdChunks);
            let mut decoded = Vec::new();
            crate::build_runtime::transfer_native_blob(
                reader,
                std::io::sink(),
                &mut decoded,
                blob,
                encoding,
            )?;
            Ok(decoded)
        })?
        .context("worker peer response unavailable")?;
    assert_eq!(decoded, bytes);
    Ok(())
}

fn verify_peer_delivery(
    endpoint: &TestEndpoint,
    client: &NativeCacheClient,
    ticket: crate::build_runtime::wire::Ticket,
    blob: BlobRef,
    bytes: &[u8],
    network: &NetworkMeter,
) -> Result<()> {
    use std::{
        io::Write,
        sync::atomic::{AtomicBool, Ordering},
    };
    let bad = Arc::new(AtomicBool::new(false));
    let corrupt = Arc::clone(&bad);
    let payload = bytes.to_vec();
    with_peer_sources(
        endpoint,
        &[blob],
        2,
        move |requested| {
            if requested != blob {
                return Ok(None);
            }
            let mut file = tempfile::tempfile()?;
            if corrupt.load(Ordering::Relaxed) {
                file.write_all(b"corrupt")?;
            } else {
                file.write_all(&payload)?;
            }
            file.rewind()?;
            Ok(Some((file, BlobEncoding::Raw)))
        },
        || {
            let plans = client.source_plans(ticket, &[blob]);
            let plan = plans
                .get(&blob.id)
                .context("missing authorized result source")?;
            assert_eq!(plan.sources.len(), 1);
            // The source grant comes from the live scheduler, but the configured
            // data fallback is deliberately unavailable. The worker must supply
            // the bytes directly without contacting that data listener.
            let unavailable = std::net::TcpListener::bind("127.0.0.1:0")?;
            let base = url::Url::parse(&format!("https://{}/", unavailable.local_addr()?))?;
            let direct = NativeCacheClient::new(
                &base,
                crate::dist::cluster::PeerTransport::new(Arc::clone(&endpoint.client)),
                Duration::from_secs(10),
                1024 * 1024,
            )?;
            let before = network
                .snapshot()
                .send
                .peers
                .values()
                .map(|peer| peer.body_bytes)
                .sum::<u64>();
            let receive = |reader, encoding| {
                let mut output = Vec::new();
                crate::build_runtime::transfer_native_blob(
                    reader,
                    std::io::sink(),
                    &mut output,
                    blob,
                    encoding,
                )?;
                Ok(output)
            };
            // A cold primary can accept TCP but never complete TLS. It must
            // not prevent delivery from the unprobed alternate.
            let stalled = std::net::TcpListener::bind("127.0.0.1:0")?;
            let mut alternate_plan = plan.clone();
            alternate_plan.sources[0].routes = sccache_peer_identity::RouteSet::new(
                stalled.local_addr()?,
                [plan.sources[0].routes.primary],
            );
            assert_eq!(
                direct
                    .try_peer_blob(&alternate_plan, receive)?
                    .context("direct worker delivery via cold alternate failed")?,
                bytes
            );
            let after = network
                .snapshot()
                .send
                .peers
                .values()
                .map(|peer| peer.body_bytes)
                .sum::<u64>();
            assert_eq!(before, after);
            bad.store(true, Ordering::Relaxed);
            assert!(direct.try_peer_blob(plan, receive)?.is_none());
            // A corrupt peer is not rescued by a scheduler payload copy.
            assert!(client.download_result(ticket, blob, Vec::new()).is_err());
            Ok(())
        },
    )
}

fn with_peer_sources(
    endpoint: &TestEndpoint,
    blobs: &[BlobRef],
    width: usize,
    open: impl Fn(BlobRef) -> Result<Option<(File, BlobEncoding)>> + Send + Sync + 'static,
    operation: impl FnOnce() -> Result<()>,
) -> Result<()> {
    with_peer_sources_for(
        endpoint,
        (
            &[Arc::clone(&endpoint.worker)],
            BlobRecipient::Node(endpoint.client.current()?.id()?),
        ),
        blobs,
        width,
        move |_, blob| open(blob),
        operation,
    )
}

fn with_peer_sources_for(
    endpoint: &TestEndpoint,
    (owners, recipient): (&[Arc<PeerCredentials>], BlobRecipient),
    blobs: &[BlobRef],
    width: usize,
    open: impl Fn(ServerId, BlobRef) -> Result<Option<(File, BlobEncoding)>> + Send + Sync + 'static,
    operation: impl FnOnce() -> Result<()>,
) -> Result<()> {
    use crate::dist::JobAuthorizer;
    let open = Arc::new(open);
    let mut listeners = Vec::new();
    let mut plans = BTreeMap::<ContentId, Vec<BlobSource>>::new();
    for owner in owners {
        let worker = owner.current()?;
        let peer = worker.id()?;
        let authorizer = super::super::JWTJobAuthorizer::boxed(
            &[7; super::super::JWT_KEY_LENGTH],
            &crate::dist::ServerNonce(1),
        )?;
        let grants = blobs
            .iter()
            .map(|&blob| Ok((blob.id, authorizer.generate_blob_token(blob, recipient)?)))
            .collect::<Result<Vec<_>>>()?;
        let revocations = Arc::new(super::super::cluster_http::Revocations::default());
        revocations.update(
            [0; 16],
            &tokio_util::sync::CancellationToken::new(),
            Vec::new(),
        );
        let open = Arc::clone(&open);
        let router = routes(
            Router::new().route(
                "/api/v3/distserver/native_blob",
                super::super::cluster_http::route(
                    MethodFilter::POST,
                    AdmissionClass::Bulk,
                    |()| Some(40),
                    move |(): &(), request| {
                        serve_peer_blob(request, &*authorizer, None, |blob| {
                            Ok(open(peer, blob)?.map(|(file, encoding)| {
                                crate::dist::WorkerBlobSource::Physical(file, encoding)
                            }))
                        })
                        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
                    },
                ),
            ),
            (),
        );
        let server = Listener::bind(
            "127.0.0.1:0".parse()?,
            Arc::new(ClusterListener::new(&worker)?),
            ListenerRole::Worker {
                scheduler: endpoint.scheduler,
                revocations,
            },
            width,
            router,
        )?;
        let advertised = sccache_peer_identity::RouteSet::new(server.local_addr()?, []);
        for (id, token) in grants {
            plans.entry(id).or_default().push(BlobSource {
                peer,
                routes: advertised.clone(),
                token,
            });
        }
        listeners.push(server);
    }
    endpoint.sources.lock().unwrap().extend(plans);
    let handles = listeners
        .into_iter()
        .map(|server| {
            let (stop, stopped) = tokio::sync::oneshot::channel();
            (stop, thread::spawn(move || server.run_until(stopped)))
        })
        .collect::<Vec<_>>();
    let outcome = operation();
    for (stop, handle) in handles {
        let _ = stop.send(());
        handle
            .join()
            .map_err(|_| anyhow::anyhow!("peer delivery test listener panicked"))??;
    }
    let mut sources = endpoint.sources.lock().unwrap();
    for blob in blobs {
        sources.remove(&blob.id);
    }
    outcome
}

fn fixture_replica_owners(endpoint: &TestEndpoint) -> Result<[Arc<PeerCredentials>; 2]> {
    let open = |config: &PeerConfig| {
        crate::dist::cluster::open_peer(config.clone(), &endpoint.url, Role::Node, || {
            Ok("replica-token".into())
        })
    };
    Ok([
        open(&endpoint.replica_config)?,
        open(&endpoint.second_replica_config)?,
    ])
}

fn counted_peer_blob(
    blob: BlobRef,
    bytes: Vec<u8>,
    attempts: Arc<Mutex<Vec<ServerId>>>,
    corrupt_first: bool,
) -> impl Fn(ServerId, BlobRef) -> Result<Option<(File, BlobEncoding)>> + Send + Sync + 'static {
    use std::io::Write;
    move |peer, requested| {
        if requested != blob {
            return Ok(None);
        }
        let first = {
            let mut attempts = attempts.lock().unwrap();
            let first = attempts.is_empty();
            attempts.push(peer);
            first
        };
        let mut file = tempfile::tempfile()?;
        if first && corrupt_first {
            let mut corrupt = bytes.clone();
            corrupt[0] ^= 0xff;
            file.write_all(&corrupt)?;
        } else {
            file.write_all(&bytes)?;
        }
        file.rewind()?;
        Ok(Some((file, BlobEncoding::Raw)))
    }
}

#[test]
fn failed_result_destination_does_not_retry_other_verified_owners() -> Result<()> {
    use crate::build_runtime::BlobDestinationError;
    with_native_service(|endpoint, sessions, network, observations| {
        let client = make_client(endpoint, "client-token")?;
        let worker_client = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let fixture = DirectUploadFixture {
            endpoint,
            sessions,
            network,
            observations,
            client: client.clone(),
            wrong_job: worker_client.clone().for_worker(JobId(43)),
            worker_client,
        };
        let (ticket, _) = fixture.admit()?;
        let bytes = b"two independently available result owners".to_vec();
        let blob = BlobRef {
            id: ContentId::of(&bytes),
            size: bytes.len() as u64,
        };
        let output = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob,
                    mode: Some(0o644),
                },
            )]),
            stdout: None,
            stderr: None,
        };
        fixture.worker_client.begin(ticket, output.clone())?;
        publish_fixture_result(&endpoint.worker_store, &output, &[(blob, &bytes)])?;
        fixture.worker_client.commit(ticket, Duration::ZERO, None)?;
        drop(fixture);
        let owners = fixture_replica_owners(endpoint)?;
        let recipient = BlobRecipient::Node(endpoint.client.current()?.id()?);
        let attempts = Arc::new(Mutex::new(Vec::new()));
        with_peer_sources_for(
            endpoint,
            (&owners, recipient),
            &[blob],
            2,
            counted_peer_blob(blob, bytes.clone(), Arc::clone(&attempts), false),
            || {
                let destination = tempfile::NamedTempFile::new()?;
                std::fs::write(destination.path(), b"unchanged")?;
                let read_only = File::open(destination.path())?;
                let expected = read_only.set_len(0).unwrap_err();
                let error = client
                    .test_download_owner_file(ticket, blob, read_only)
                    .unwrap_err();
                assert!(error.is::<BlobDestinationError>(), "{error:#}");
                assert_eq!(
                    error
                        .downcast_ref::<std::io::Error>()
                        .and_then(std::io::Error::raw_os_error),
                    expected.raw_os_error()
                );
                assert_eq!(attempts.lock().unwrap().len(), 1);
                assert_eq!(std::fs::read(destination.path())?, b"unchanged");
                Ok(())
            },
        )?;
        attempts.lock().unwrap().clear();
        with_peer_sources_for(
            endpoint,
            (&owners, recipient),
            &[blob],
            2,
            counted_peer_blob(blob, bytes.clone(), Arc::clone(&attempts), true),
            || {
                let mut file =
                    client.test_download_owner_file(ticket, blob, tempfile::tempfile()?)?;
                file.rewind()?;
                let mut received = Vec::new();
                file.read_to_end(&mut received)?;
                assert_eq!(received, bytes);
                let attempts = attempts.lock().unwrap();
                assert_eq!(attempts.len(), 2);
                assert_ne!(attempts[0], attempts[1]);
                Ok(())
            },
        )?;
        client.close(ticket)?;
        Ok(())
    })
}

#[cfg(target_os = "linux")]
fn prepare_peer_input_fixture(
    endpoint: &TestEndpoint,
    client: &NativeCacheClient,
    ticket: Ticket,
    spec: &ExecutionSpec,
    blobs: [BlobRef; 2],
) -> Result<crate::dist::native::PreparedWorker> {
    use crate::{
        build_runtime::ExecutionPolicy,
        dist::native::{ArtifactGrace, PackageTransportTracker, WorkerDelivery, WorkerPreparation},
    };
    let scratch = tempfile::tempdir()?;
    let policy = ExecutionPolicy {
        platform: spec.platform,
        bubblewrap: "/usr/bin/bwrap".into(),
        scratch: scratch.path().to_owned(),
        timeout: Duration::from_secs(10),
        max_result_bytes: 1024,
        compiler_cgroup: None,
    };
    let transport =
        PackageTransportTracker::new(crate::build_runtime::wire::WorkerTiming::default())?;
    let queue = crate::dist::execution_queue::ExecutionQueue::new(1);
    let grace = ArtifactGrace::new(Duration::from_secs(60), 1024 * 1024)?;
    let delivery = WorkerDelivery {
        renewal_interval: Duration::from_secs(1),
        package_import: None,
        package_origins: None,
        transport: &transport,
        owner_leases: &endpoint.owner_leases,
        execution_queue: &queue,
        artifact_grace: &grace,
    };
    crate::http_client::io_runtime()?.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(15),
            client.prepare_on_worker(
                ticket,
                spec,
                &endpoint.worker_store,
                &policy,
                delivery,
                WorkerPreparation {
                    trace_parent: None,
                    cancelled: tokio_util::sync::CancellationToken::new(),
                    input_totals: crate::dist::NativeInputTotals::from_blobs(
                        &blobs.into_iter().map(|blob| (blob.id, blob.size)).collect(),
                    ),
                    on_progress: &mut |_| {},
                    on_authorized: || std::future::ready(Ok(())),
                },
            ),
        )
        .await?
    })
}

#[cfg(target_os = "linux")]
#[test]
fn failed_worker_staging_never_retries_owners_or_requests_origin() -> Result<()> {
    use crate::build_runtime::BlobDestinationError;
    use std::sync::atomic::Ordering;
    with_native_service(|endpoint, _, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let worker = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let owners = fixture_replica_owners(endpoint)?;
        let recipient = BlobRecipient::Node(endpoint.worker.current()?.id()?);
        let store = &endpoint.worker_store;
        let resident_bytes = b"already resident";
        let resident = BlobRef {
            id: ContentId::of(resident_bytes),
            size: resident_bytes.len() as u64,
        };
        store.publish_tree(
            &NativeStore::blob_retention_manifest(resident)?,
            vec![store.stage_expected(resident, &resident_bytes[..])?],
        )?;
        for failed_destination in [true, false] {
            let bytes = vec![if failed_destination { 0x55 } else { 0x66 }; 4096];
            let blob = BlobRef {
                id: ContentId::of(&bytes),
                size: bytes.len() as u64,
            };
            let (ticket, id, spec) = admit_lazy_input_fixture(&client, blob, resident)?;
            assert!(matches!(
                client.schedule(ticket, spec.clone())?,
                ScheduleReply::Assigned(_)
            ));
            let attempts = Arc::new(Mutex::new(Vec::new()));
            let staging = store.root().join("staging");
            let saved = store.root().join("staging-fixture-backup");
            if failed_destination {
                std::fs::rename(&staging, &saved)?;
                std::fs::write(&staging, b"not a directory")?;
            }
            let result = with_peer_sources_for(
                endpoint,
                (&owners, recipient),
                &[blob],
                2,
                counted_peer_blob(
                    blob,
                    bytes.clone(),
                    Arc::clone(&attempts),
                    !failed_destination,
                ),
                || {
                    let result = prepare_peer_input_fixture(
                        endpoint,
                        &worker,
                        ticket,
                        &spec,
                        [blob, resident],
                    );
                    if failed_destination {
                        let Err(error) = result else {
                            anyhow::bail!("invalid staging destination accepted");
                        };
                        assert!(error.is::<BlobDestinationError>(), "{error:#}");
                        assert_eq!(
                            error
                                .downcast_ref::<std::io::Error>()
                                .map(std::io::Error::kind),
                            Some(std::io::ErrorKind::NotADirectory)
                        );
                        assert_eq!(attempts.lock().unwrap().len(), 1);
                        assert!(store.open_available_physical(blob)?.is_none());
                        assert!(store.lookup_tree(id)?.is_none());
                    } else {
                        let prepared = result?;
                        let attempts = attempts.lock().unwrap();
                        assert_eq!(attempts.len(), 2);
                        assert_ne!(attempts[0], attempts[1]);
                        let mut received = Vec::new();
                        store
                            .open_available_blob(blob)?
                            .context("missing verified alternate")?
                            .read_to_end(&mut received)?;
                        assert_eq!(received, bytes);
                        assert!(store.lookup_tree(id)?.is_some());
                        drop(prepared);
                    }
                    assert_eq!(endpoint.prefetch_requests.load(Ordering::Relaxed), 0);
                    Ok(())
                },
            );
            if failed_destination {
                std::fs::remove_file(&staging)?;
                std::fs::rename(&saved, &staging)?;
            }
            result?;
            client.close(ticket)?;
        }
        Ok(())
    })
}

#[test]
fn stalled_bulk_uploads_leave_lease_and_dispatch_lanes_available() -> Result<()> {
    use crate::build_runtime::{TreeEntry, TreePath};
    use bytes::Bytes;
    use futures::{StreamExt, stream};
    const PAYLOAD: usize = 256 * 1024;

    with_native_service(|endpoint, _, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let worker = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let metadata = bulk_upload_fixture_metadata();
        let root = TreeManifest {
            root: metadata,
            entries: BTreeMap::new(),
        };
        let offer = client.offer_tree(&root)?;
        client.commit_tree(offer.ticket)?;
        let spec = action(&root)?;
        let NativeAdmission::Compile { ticket } = client.admit(
            None,
            &spec,
            crate::build_runtime::ActionMode::Reuse,
            &BTreeMap::new(),
        )?
        else {
            anyhow::bail!("expected compilation");
        };

        let transport = endpoint.worker_transport(&endpoint.client)?;
        let upload_path = "/api/v1/distserver/tree_upload";
        let runtime = crate::http_client::io_runtime()?;
        let mut uploads = Vec::new();
        for byte in 0_u8..4 {
            let bytes = vec![byte; PAYLOAD];
            let blob = BlobRef {
                id: ContentId::of(&bytes),
                size: PAYLOAD as u64,
            };
            let tree = TreeManifest {
                root: metadata,
                entries: BTreeMap::from([(
                    TreePath::new(b"input".to_vec())?,
                    TreeEntry::File { blob, metadata },
                )]),
            };
            let offer = client.offer_tree(&tree)?;
            assert_eq!(offer.missing, vec![blob]);
            let header = UploadHeader {
                ticket: offer.ticket,
                blob,
                encoding: BlobEncoding::Raw as u8,
            }
            .to_wire()
            .to_vec();
            let (resume, paused) = tokio::sync::oneshot::channel::<()>();
            let stream = stream::once(async move { Ok::<_, std::io::Error>(Bytes::from(header)) })
                .chain(stream::once(async move {
                    paused.await.map_err(std::io::Error::other)?;
                    Ok(Bytes::from(bytes))
                }));
            let request = transport
                .request(http::Method::POST, upload_path)?
                .header("Content-Type", "application/octet-stream")
                .body(wreq::Body::wrap_stream(stream))
                .timeout(Duration::from_secs(20));
            uploads.push((
                resume,
                runtime.spawn(async move { request.send().await }),
                offer.ticket,
                tree.id()?,
            ));
        }

        verify_saturated_bulk_lane(endpoint, &transport)?;
        assert_eq!(client.status(ticket)?, NativeStatus::Compiling);
        client.renew(ticket)?;
        client.renew_tree(uploads[0].2)?;
        assert!(matches!(
            client.schedule(ticket, spec)?,
            ScheduleReply::Assigned(_)
        ));
        worker.renew(ticket)?;

        // Resume each valid upload, and verify all four reservations can publish.
        let tasks = uploads
            .into_iter()
            .map(|(resume, task, ticket, id)| {
                resume
                    .send(())
                    .map_err(|()| anyhow::anyhow!("upload stopped before resume"))?;
                Ok((task, ticket, id))
            })
            .collect::<Result<Vec<_>>>()?;
        for (task, ticket, id) in tasks {
            runtime.block_on(task)??.error_for_status()?;
            assert_eq!(client.commit_tree(ticket)?, id);
        }
        Ok(())
    })
}

fn verify_saturated_bulk_lane(
    endpoint: &TestEndpoint,
    transport: &sccache_cluster_identity::ClusterHttpClient,
) -> Result<()> {
    let runtime = crate::http_client::io_runtime()?;
    let upload_path = "/api/v1/distserver/tree_upload";
    // The worker counts body claims only after exact sender authorization.
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if endpoint.ingress.active_uploads() == 4 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
    })?;

    let rejected = runtime.block_on(
        transport
            .request(http::Method::POST, upload_path)?
            .header("Content-Type", "application/octet-stream")
            .body(Vec::new())
            .timeout(Duration::from_secs(3))
            .send(),
    )?;
    assert_eq!(rejected.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

const fn bulk_upload_fixture_metadata() -> TreeMetadata {
    TreeMetadata {
        mode: 0o755,
        modified: TreeTimestamp {
            seconds: 1,
            nanoseconds: 0,
        },
    }
}

#[test]
fn authenticated_peer_content_reports_service_timing_without_changing_bytes() -> Result<()> {
    use crate::dist::http::transport::PeerServiceTiming;
    with_native_service(|endpoint, _, _, _| {
        let bytes = b"timed worker content";
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob,
                    mode: Some(0o644),
                },
            )]),
            stdout: None,
            stderr: None,
        };
        publish_fixture_result(&endpoint.worker_store, &manifest, &[(blob, bytes)])?;
        let authorizer = super::super::JWTJobAuthorizer::boxed(
            &[7; super::super::JWT_KEY_LENGTH],
            &crate::dist::ServerNonce(1),
        )?;
        let token = authorizer
            .generate_blob_token(blob, BlobRecipient::Node(endpoint.client.current()?.id()?))?;
        let transport = endpoint.worker_transport(&endpoint.client)?;
        crate::http_client::io_runtime()?.block_on(async {
            let response = transport
                .request(http::Method::POST, crate::dist::http::paths::WORKER_BLOB)?
                .bearer_auth(token)
                .header("Content-Type", "application/octet-stream")
                .body(sccache_binary_codec::encoding().encode(&blob)?)
                .timeout(Duration::from_secs(5))
                .send()
                .await?
                .error_for_status()?;
            let timing = PeerServiceTiming::read(response.headers())
                .context("authenticated content reply omitted server timing")?;
            assert!(timing.handler > 0);
            let encoding = BlobEncoding::from_http_value(
                response
                    .headers()
                    .get("x-sccache-cas-encoding")
                    .context("missing encoding")?
                    .to_str()?,
            )?;
            let mut decoded = Vec::new();
            crate::build_runtime::transfer_native_blob(
                Cursor::new(response.bytes().await?),
                std::io::sink(),
                &mut decoded,
                blob,
                encoding,
            )?;
            assert_eq!(decoded, bytes);
            Ok(())
        })
    })
}

#[test]
fn worker_owned_publication_and_verified_client_hit_over_http() -> Result<()> {
    with_native_service(|endpoint, sessions, network, observations| {
        let client = make_client(endpoint, "client-token")?;
        let worker_client = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let wrong_job = worker_client.clone().for_worker(JobId(43));
        let fixture = DirectUploadFixture {
            endpoint,
            sessions,
            network,
            observations,
            client,
            worker_client,
            wrong_job,
        };
        let (ticket, spec) = fixture.admit()?;
        let bytes = vec![0x5a; 2 * 1024 * 1024];
        let blob = BlobRef {
            id: ContentId::of(&bytes),
            size: u64::try_from(bytes.len())?,
        };
        let output = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob,
                    mode: Some(0o644),
                },
            )]),
            stdout: None,
            stderr: None,
        };
        fixture.verify_negotiation(ticket, blob, &bytes, &output)?;
        fixture.verify_commit(ticket, blob, &bytes, &output)?;
        fixture.verify_delivery_metrics(ticket);
        fixture.verify_hit(ticket, &spec, &output)
    })
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
#[test]
fn retained_archive_projection_delivers_verified_logical_blob_over_http() -> Result<()> {
    use crate::build_runtime::{OwnerProjection, archive::ArchiveProjection};
    let bytes = crate::compiler::projection_archive_fixture()?;
    let original = BlobRef {
        id: ContentId::of(&bytes),
        size: bytes.len() as u64,
    };
    let recipe =
        ArchiveProjection::derive(original, &bytes)?.context("missing fixture projection")?;
    let projected = recipe.projected();
    let mut expected = Vec::new();
    recipe.materialize(original, &mut Cursor::new(&bytes), &mut expected)?;
    with_native_service(|endpoint, sessions, network, observations| {
        let client = make_client(endpoint, "client-token")?;
        let worker_client = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let fixture = DirectUploadFixture {
            endpoint,
            sessions,
            network,
            observations,
            client: client.clone(),
            wrong_job: worker_client.clone().for_worker(JobId(43)),
            worker_client,
        };
        let (ticket, _) = fixture.admit()?;
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob: original,
                    mode: Some(0o644),
                },
            )]),
            stdout: None,
            stderr: None,
        };
        fixture.worker_client.begin(ticket, manifest.clone())?;
        publish_fixture_result(&endpoint.worker_store, &manifest, &[(original, &bytes)])?;
        fixture.worker_client.commit(ticket, Duration::ZERO, None)?;
        drop(fixture);
        let group = client.open_retention()?;
        client.retain_result(group, ticket, manifest.id()?)?;
        let local_group = client.open_retention()?;
        client.retain_result(local_group, ticket, manifest.id()?)?;
        client.close(ticket)?;
        assert!(client.download_retained(group, projected).is_err());
        assert!(
            client
                .project_retained_archives(
                    group,
                    &[BlobRef {
                        size: original.size + 1,
                        ..original
                    }]
                )
                .is_err()
        );
        // The maximum scheduler batch exercises worker splitting and the
        // response size (larger than the corresponding request body).
        let count = crate::build_runtime::wire::MAX_SOURCE_BATCH;
        let reply = client.project_retained_archives(group, &vec![original; count])?;
        assert_eq!(reply, vec![OwnerProjection::Projected(projected); count]);
        assert_eq!(
            client.project_retained_archives(group, &[original])?,
            vec![OwnerProjection::Projected(projected)]
        );
        assert!(
            endpoint
                .worker_store
                .open_available_physical(projected)?
                .is_none()
        );
        let mut received = Vec::new();
        client
            .download_retained(group, projected)?
            .read_to_end(&mut received)?;
        assert_eq!(received, expected);
        verify_projected_worker_input(endpoint, &client, projected, &expected, group)?;
        assert!(client.download_retained(group, projected).is_err());
        assert_eq!(
            client.project_retained_archives(local_group, &[original])?,
            vec![OwnerProjection::Projected(projected)]
        );
        verify_local_projected_input(endpoint, &client, original, projected, &expected)?;
        client.close_retention(local_group)?;

        Ok(())
    })
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn verify_projected_worker_input(
    endpoint: &TestEndpoint,
    client: &NativeCacheClient,
    projected: BlobRef,
    expected: &[u8],
    group: crate::build_runtime::wire::Ticket,
) -> Result<()> {
    let worker = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
    let unused = BlobRef {
        id: ContentId::of(b"not on any worker"),
        size: 17,
    };
    let (ticket, id, spec) = admit_lazy_input_fixture(client, projected, unused)?;
    assert!(matches!(
        client.schedule(ticket, spec)?,
        ScheduleReply::Assigned(_)
    ));
    let read = worker.open_tree(ticket, id)?;
    let plans = worker.source_plans(read.ticket, &[unused, projected]);
    assert_eq!(plans[&unused.id].sources.len(), 0);
    assert_eq!(
        plans[&projected.id].sources[0].peer,
        endpoint.worker.current()?.id()?
    );
    verify_compressed_download(&worker, read.ticket, projected, expected)?;
    // The logical source is not a physical CAS resident, and the worker
    // fetched the exact bytes without a client-origin upload.
    assert!(
        endpoint
            .worker_store
            .open_available_physical(projected)?
            .is_none()
    );
    client.close_retention(group)?;
    assert_eq!(
        worker.source_plans(read.ticket, &[projected])[&projected.id]
            .sources
            .len(),
        0
    );
    worker.close_tree_delivery(read.ticket)?;
    client.close(ticket)?;
    Ok(())
}

#[cfg(all(feature = "dist-client", target_os = "linux"))]
fn verify_local_projected_input(
    endpoint: &TestEndpoint,
    client: &NativeCacheClient,
    original: BlobRef,
    projected: BlobRef,
    expected: &[u8],
) -> Result<()> {
    use crate::{
        build_runtime::ExecutionPolicy,
        dist::native::{ArtifactGrace, PackageTransportTracker, WorkerDelivery, WorkerPreparation},
    };
    let worker = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
    // Both input identities can be resolved on this worker. The original
    // is physical; the projection has only a live local recipe. Withhold
    // all HTTP source routes for the latter. No origin uploader runs.
    endpoint
        .sources
        .lock()
        .unwrap()
        .insert(projected.id, Vec::new());
    let (ticket, id, spec) = admit_lazy_input_fixture(client, projected, original)?;
    assert!(matches!(
        client.schedule(ticket, spec.clone())?,
        ScheduleReply::Assigned(_)
    ));
    let scratch = tempfile::tempdir()?;
    let policy = ExecutionPolicy {
        platform: spec.platform,
        bubblewrap: "/usr/bin/bwrap".into(),
        scratch: scratch.path().to_owned(),
        timeout: Duration::from_secs(10),
        max_result_bytes: 1024,
        compiler_cgroup: None,
    };
    let transport =
        PackageTransportTracker::new(crate::build_runtime::wire::WorkerTiming::default())?;
    let queue = crate::dist::execution_queue::ExecutionQueue::new(1);
    let grace = ArtifactGrace::new(Duration::from_secs(60), 1024 * 1024)?;
    let delivery = WorkerDelivery {
        renewal_interval: Duration::from_secs(1),
        package_import: None,
        package_origins: None,
        transport: &transport,
        owner_leases: &endpoint.owner_leases,
        execution_queue: &queue,
        artifact_grace: &grace,
    };
    let prepared = crate::http_client::io_runtime()?.block_on(worker.prepare_on_worker(
        ticket,
        &spec,
        &endpoint.worker_store,
        &policy,
        delivery,
        WorkerPreparation {
            trace_parent: None,
            cancelled: tokio_util::sync::CancellationToken::new(),
            input_totals: crate::dist::NativeInputTotals::from_blobs(&BTreeMap::from([
                (original.id, original.size),
                (projected.id, projected.size),
            ])),
            on_progress: &mut |_| {},
            on_authorized: || std::future::ready(Ok(())),
        },
    ))?;
    let mut actual = Vec::new();
    endpoint
        .worker_store
        .open_available_blob(projected)?
        .context("missing locally staged projection")?
        .read_to_end(&mut actual)?;
    assert_eq!(actual, expected);
    assert!(endpoint.worker_store.lookup_tree(id)?.is_some());
    drop(prepared);
    client.close(ticket)?;
    endpoint.sources.lock().unwrap().remove(&projected.id);
    Ok(())
}

#[cfg(feature = "dist-client")]
fn wait_for_cancellation_fixture(mut entered: impl FnMut() -> bool) -> Result<()> {
    use std::time::Instant;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !entered() {
        ensure!(
            Instant::now() < deadline,
            "fixture did not reach cancellation point"
        );
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

#[cfg(feature = "dist-client")]
fn cancelled_action(
    client: &NativeCacheClient,
    spec: &ExecutionSpec,
    entered: impl FnMut() -> bool,
    release: impl FnOnce(),
) -> Result<()> {
    use crate::dist::native::{NativeBuildPolicy, action::ActionControl};
    let root = crate::build_runtime::MappedTree::new(bulk_upload_fixture_metadata()).prepare()?;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("obj");
    std::fs::write(&path, b"existing output")?;
    let control = ActionControl::new(Duration::from_secs(30))?;
    let scoped = client.clone().for_action(control.clone());
    let policy = NativeBuildPolicy {
        mode: ActionMode::Reuse,
        timeout: Duration::from_secs(30),
        renewal_interval: Duration::from_secs(2),
        max_result_bytes: limits().max_result_bytes,
        delivery_umask: None,
        relocate_split_dwarf: false,
        gcov_delivery: None,
        planned_dep_info: None,
    };
    thread::scope(|scope| {
        let (done, completion) = std::sync::mpsc::channel();
        let destinations = BTreeMap::from([("obj".into(), path.clone())]);
        let actor = scope.spawn(move || {
            let result = scoped.run_action(spec, &[root], &destinations, &policy);
            let _ = done.send(result.map(|_| ()));
        });
        let reached = wait_for_cancellation_fixture(entered);
        control.cancellation().cancel();
        let result = completion.recv_timeout(Duration::from_secs(3));
        release();
        actor
            .join()
            .map_err(|_| anyhow::anyhow!("cancelled actor panicked"))?;
        reached?;
        let error = result?.expect_err("cancelled action succeeded");
        assert!(format!("{error:#}").contains("cancelled"), "{error:#}");
        assert_eq!(std::fs::read(path)?, b"existing output");
        Ok(())
    })
}

// Measure the extra authenticated round trip separately from admission work.
#[test]
#[ignore = "manual timing on an isolated authenticated listener"]
fn admission_reservation_rpc_latency() -> Result<()> {
    with_native_service(|endpoint, sessions, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let mut samples = Vec::new();
        for index in 0..68 {
            let start = std::time::Instant::now();
            let reservation = Reservation::open(&client, Duration::from_secs(2))?;
            let elapsed = start.elapsed();
            let status = sessions.telemetry()?.tickets.context("ticket snapshot")?;
            assert_eq!(status.admitting, 1);
            drop(reservation);
            assert_eq!(
                sessions
                    .telemetry()?
                    .tickets
                    .context("ticket snapshot")?
                    .registered,
                0
            );
            if index >= 4 {
                samples.push(elapsed);
            }
        }
        samples.sort_unstable();
        println!(
            "authenticated admission-open: n={}, median={:?}, p95={:?}, min={:?}, max={:?}",
            samples.len(),
            samples[samples.len() / 2],
            samples[60],
            samples[0],
            samples[63],
        );
        Ok(())
    })
}

#[cfg(feature = "dist-client")]
#[test]
fn cancellation_releases_waiter_without_closing_existing_producer() -> Result<()> {
    with_native_service(|endpoint, sessions, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let root =
            crate::build_runtime::MappedTree::new(bulk_upload_fixture_metadata()).prepare()?;
        let spec = action(root.manifest())?;
        let declared = BTreeMap::from([(root.id(), root.manifest().clone())]);
        let NativeAdmission::Compile { ticket } =
            client.admit(None, &spec, ActionMode::Reuse, &declared)?
        else {
            anyhow::bail!("expected initial producer");
        };
        let before = sessions.admission_stats().in_flight;
        cancelled_action(
            &client,
            &spec,
            || sessions.admission_stats().in_flight > before,
            || {},
        )?;
        assert_eq!(
            sessions
                .telemetry()?
                .tickets
                .context("ticket snapshot")?
                .action,
            1
        );
        client.close(ticket)?;
        assert_eq!(
            sessions
                .telemetry()?
                .tickets
                .context("ticket snapshot")?
                .action,
            0
        );
        Ok(())
    })
}

#[cfg(feature = "dist-client")]
#[test]
fn expired_allocation_releases_dispatch_for_retry() -> Result<()> {
    use std::sync::atomic::Ordering;
    with_native_service_timeout(Duration::from_millis(250), |endpoint, _, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let root =
            crate::build_runtime::MappedTree::new(bulk_upload_fixture_metadata()).prepare()?;
        let spec = action(root.manifest())?;
        let declared = BTreeMap::from([(root.id(), root.manifest().clone())]);
        let NativeAdmission::Compile { ticket } =
            client.admit(None, &spec, ActionMode::Reuse, &declared)?
        else {
            anyhow::bail!("expected compile admission");
        };
        endpoint
            .pause_schedule
            .enabled
            .store(true, Ordering::Release);
        assert!(client.schedule(ticket, spec.clone()).is_err());
        assert!(endpoint.pause_schedule.entered.load(Ordering::Acquire));
        endpoint
            .pause_schedule
            .enabled
            .store(false, Ordering::Release);
        assert!(client.schedule(ticket, spec.clone()).is_ok());
        // The real HTTP allocation timeout cancels the first dispatch.
        // Weak references distinguish identity without retaining the shared tree reference array.
        {
            let observed = endpoint.allocation_inputs.lock().unwrap();
            assert!(observed.len() >= 2);
            assert!(observed.windows(2).all(|pair| pair[0].ptr_eq(&pair[1])));
            assert!(observed.iter().all(|inputs| inputs.upgrade().is_none()));
            drop(observed);
        }
        let attempts = endpoint.allocation_inputs.lock().unwrap().len();
        assert!(client.schedule(ticket, spec).is_ok());
        assert_eq!(endpoint.allocation_inputs.lock().unwrap().len(), attempts);
        client.close(ticket)?;
        Ok(())
    })
}

#[cfg(feature = "dist-client")]
#[test]
fn cancellation_closes_ticket_during_stalled_allocation() -> Result<()> {
    use std::sync::atomic::Ordering;
    with_native_service(|endpoint, sessions, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let root =
            crate::build_runtime::MappedTree::new(bulk_upload_fixture_metadata()).prepare()?;
        let spec = action(root.manifest())?;
        let pause = &endpoint.pause_schedule;
        pause.enabled.store(true, Ordering::Release);
        cancelled_action(
            &client,
            &spec,
            || pause.entered.load(Ordering::Acquire),
            || {
                pause.release.notify_one();
            },
        )?;
        assert_eq!(
            sessions
                .telemetry()?
                .tickets
                .context("ticket snapshot")?
                .action,
            0
        );
        let declared = BTreeMap::from([(root.id(), root.manifest().clone())]);
        let NativeAdmission::Compile { ticket } =
            client.admit(None, &spec, ActionMode::Reuse, &declared)?
        else {
            anyhow::bail!("cancelled allocation retained producer");
        };
        client.close(ticket)?;
        Ok(())
    })
}

#[cfg(feature = "dist-client")]
#[test]
fn cancellation_during_initial_admission_releases_ambiguous_owner_lease() -> Result<()> {
    use std::sync::atomic::Ordering;
    with_native_service(|endpoint, sessions, network, observations| {
        let client = make_client(endpoint, "client-token")?;
        let worker_client = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let fixture = DirectUploadFixture {
            endpoint,
            sessions,
            network,
            observations,
            client,
            wrong_job: worker_client.clone().for_worker(JobId(43)),
            worker_client,
        };
        let (ticket, spec) = fixture.admit()?;
        let bytes = b"admission result";
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let output = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob,
                    mode: Some(0o644),
                },
            )]),
            stdout: None,
            stderr: None,
        };
        fixture.worker_client.begin(ticket, output.clone())?;
        publish_fixture_result(&endpoint.worker_store, &output, &[(blob, bytes)])?;
        fixture
            .worker_client
            .commit(ticket, Duration::from_secs(300), None)?;
        let pause = &endpoint.pause_owner;
        pause.gate.enabled.store(true, Ordering::Release);
        cancelled_action(
            &fixture.client,
            &spec,
            || pause.gate.entered.load(Ordering::Acquire),
            || {
                pause.gate.enabled.store(false, Ordering::Release);
                pause.gate.release.notify_one();
            },
        )?;
        wait_for_cancellation_fixture(|| pause.released.load(Ordering::Acquire))?;
        assert_eq!(
            sessions
                .telemetry()?
                .tickets
                .context("ticket snapshot")?
                .action,
            1
        );
        let NativeAdmission::Hit {
            ticket: hit,
            manifest,
            ..
        } = fixture
            .client
            .admit(None, &spec, ActionMode::Reuse, &BTreeMap::new())?
        else {
            anyhow::bail!("cancelled owner discovery blocked a subsequent hit");
        };
        assert_eq!(manifest, output);
        fixture.client.close(hit)?;
        fixture.client.close(ticket)?;
        drop(fixture);
        Ok(())
    })
}

#[cfg(feature = "dist-client")]
#[test]
fn cancellation_during_peer_delivery_preserves_destination() -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    with_native_service(|endpoint, sessions, network, observations| {
        let client = make_client(endpoint, "client-token")?;
        let worker_client = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let fixture = DirectUploadFixture {
            endpoint,
            sessions,
            network,
            observations,
            client,
            wrong_job: worker_client.clone().for_worker(JobId(43)),
            worker_client,
        };
        let (ticket, spec) = fixture.admit()?;
        let bytes = b"new result";
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let output = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob,
                    mode: Some(0o644),
                },
            )]),
            stdout: None,
            stderr: None,
        };
        fixture.worker_client.begin(ticket, output.clone())?;
        publish_fixture_result(&endpoint.worker_store, &output, &[(blob, bytes)])?;
        fixture
            .worker_client
            .commit(ticket, Duration::from_secs(300), None)?;
        let entered = Arc::new(AtomicUsize::new(0));
        let released = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let peer_entered = Arc::clone(&entered);
        let peer_released = Arc::clone(&released);
        let owners = fixture_replica_owners(endpoint)?;
        let recipient = BlobRecipient::Node(endpoint.client.current()?.id()?);
        with_peer_sources_for(
            endpoint,
            (&owners, recipient),
            &[blob],
            2,
            move |_, _| {
                use std::io::Write;
                peer_entered.fetch_add(1, Ordering::Release);
                let (lock, ready) = &*peer_released;
                let (guard, _) = ready
                    .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(10), |done| {
                        !*done
                    })
                    .unwrap();
                drop(guard);
                let mut file = tempfile::tempfile()?;
                file.write_all(bytes)?;
                file.rewind()?;
                Ok(Some((file, BlobEncoding::Raw)))
            },
            || {
                cancelled_action(
                    &fixture.client,
                    &spec,
                    || entered.load(Ordering::Acquire) != 0,
                    || {
                        let (lock, ready) = &*released;
                        *lock.lock().unwrap() = true;
                        ready.notify_all();
                    },
                )
            },
        )?;
        assert_eq!(entered.load(Ordering::Acquire), 1);
        assert_eq!(
            sessions
                .telemetry()?
                .tickets
                .context("ticket snapshot")?
                .action,
            1
        );
        fixture.client.close(ticket)?;
        drop(fixture);
        Ok(())
    })
}

/// A real authenticated peer refuses to complete any of the three result
/// bodies until all three HTTP requests have arrived. Serial delivery cannot
/// pass by merely completing a set of small, fast requests.
#[cfg(feature = "dist-client")]
#[test]
fn result_delivery_overlaps_independent_authenticated_peer_requests() -> Result<()> {
    with_native_service(|endpoint, sessions, network, observations| {
        let client = make_client(endpoint, "client-token")?;
        let worker_client = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let fixture = DirectUploadFixture {
            endpoint,
            sessions,
            network,
            observations,
            client,
            wrong_job: worker_client.clone().for_worker(JobId(43)),
            worker_client,
        };
        let (ticket, spec) = fixture.admit()?;
        let payloads = [b"object".as_slice(), b"stdout", b"stderr"].map(|bytes| {
            (
                BlobRef {
                    id: ContentId::of(bytes),
                    size: bytes.len() as u64,
                },
                bytes,
            )
        });
        let output = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob: payloads[0].0,
                    mode: Some(0o644),
                },
            )]),
            stdout: Some(payloads[1].0),
            stderr: Some(payloads[2].0),
        };
        fixture.worker_client.begin(ticket, output.clone())?;
        publish_fixture_result(&endpoint.worker_store, &output, &payloads)?;
        assert_eq!(
            fixture
                .worker_client
                .commit(ticket, Duration::from_secs(300), None)?,
            output
        );
        let gate = Arc::new(ResultOverlap::default());
        let overlap = Arc::clone(&gate);
        let blobs = payloads.map(|(blob, _)| blob);
        with_peer_sources(
            endpoint,
            &blobs,
            4,
            move |blob| {
                use std::io::Write;
                let Some((_, bytes)) = payloads.iter().find(|(reference, _)| *reference == blob)
                else {
                    return Ok(None);
                };
                overlap.arrive(payloads.len())?;
                let mut file = tempfile::tempfile()?;
                file.write_all(bytes)?;
                file.rewind()?;
                Ok(Some((file, BlobEncoding::Raw)))
            },
            || verify_overlapping_result(&fixture.client, ticket, &spec, payloads, &gate),
        )
    })
}

#[cfg(feature = "dist-client")]
fn verify_overlapping_result(
    client: &NativeCacheClient,
    ticket: crate::build_runtime::wire::Ticket,
    spec: &ExecutionSpec,
    payloads: [(BlobRef, &[u8]); 3],
    gate: &ResultOverlap,
) -> Result<()> {
    use std::sync::atomic::Ordering;
    // Warm the route independently of the overlap measurement.
    let plans = client.source_plans(ticket, &[payloads[0].0]);
    let plan = plans
        .get(&payloads[0].0.id)
        .context("missing warmup source")?;
    client
        .try_peer_blob(plan, |reader, encoding| {
            crate::build_runtime::transfer_native_blob(
                reader,
                std::io::sink(),
                std::io::sink(),
                payloads[0].0,
                encoding,
            )
        })?
        .context("warmup peer delivery failed")?;
    gate.enabled.store(true, Ordering::Release);
    let root = crate::build_runtime::MappedTree::new(TreeMetadata {
        mode: 0o755,
        modified: TreeTimestamp {
            seconds: 1,
            nanoseconds: 0,
        },
    })
    .prepare()?;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("obj");
    let policy = crate::dist::native::NativeBuildPolicy {
        mode: crate::build_runtime::ActionMode::Reuse,
        timeout: Duration::from_secs(20),
        renewal_interval: Duration::from_secs(2),
        max_result_bytes: limits().max_result_bytes,
        delivery_umask: None,
        relocate_split_dwarf: false,
        gcov_delivery: None,
        planned_dep_info: None,
    };
    let output = client.run_action(
        spec,
        &[root],
        &BTreeMap::from([("obj".into(), path.clone())]),
        &policy,
    )?;
    assert_eq!(std::fs::read(path)?, payloads[0].1);
    assert_eq!(output.output.stdout, payloads[1].1);
    assert_eq!(output.output.stderr, payloads[2].1);
    assert_eq!(*gate.arrivals.lock().unwrap(), payloads.len());
    assert!(
        !gate.timed_out.load(Ordering::Acquire),
        "result transfers were serialized"
    );
    client.close(ticket)?;
    Ok(())
}

#[cfg(feature = "dist-client")]
#[derive(Default)]
struct ResultOverlap {
    enabled: std::sync::atomic::AtomicBool,
    timed_out: std::sync::atomic::AtomicBool,
    arrivals: Mutex<usize>,
    ready: std::sync::Condvar,
}

#[cfg(feature = "dist-client")]
impl ResultOverlap {
    fn record_arrival(&self) -> std::sync::MutexGuard<'_, usize> {
        let mut arrivals = self.arrivals.lock().unwrap();
        *arrivals += 1;
        self.ready.notify_all();
        arrivals
    }

    fn arrive(&self, count: usize) -> Result<()> {
        use std::sync::atomic::Ordering;
        if !self.enabled.load(Ordering::Acquire) {
            return Ok(());
        }
        let (guard, _) = self
            .ready
            .wait_timeout_while(self.record_arrival(), Duration::from_secs(5), |arrived| {
                *arrived < count
            })
            .unwrap();
        let incomplete = *guard < count;
        drop(guard);
        if incomplete {
            self.timed_out.store(true, Ordering::Release);
            anyhow::bail!("independent result requests did not overlap");
        }
        Ok(())
    }
}

struct DirectUploadFixture<'a> {
    endpoint: &'a TestEndpoint,
    sessions: &'a NativeSessions,
    network: &'a NetworkMeter,
    observations: &'a Observations,
    client: NativeCacheClient,
    worker_client: NativeCacheClient,
    wrong_job: NativeCacheClient,
}

impl DirectUploadFixture<'_> {
    fn admit(&self) -> Result<(crate::build_runtime::wire::Ticket, ExecutionSpec)> {
        let (url, client, worker_client, wrong_job) = (
            self.endpoint,
            &self.client,
            &self.worker_client,
            &self.wrong_job,
        );
        let unauthorized = make_client(url, "bad-token");
        let root = TreeManifest {
            root: TreeMetadata {
                mode: 0o755,
                modified: TreeTimestamp {
                    seconds: 1,
                    nanoseconds: 0,
                },
            },
            entries: BTreeMap::new(),
        };
        let offer = client.offer_tree(&root)?;
        assert_eq!(offer.missing, [] as [sccache_build::BlobRef; 0]);
        assert_eq!(client.commit_tree(offer.ticket)?, root.id()?);
        let spec = action(&root)?;

        assert!(unauthorized.is_err());

        let producer = crate::latency_trace::TraceContext::request("http-producer");
        let waiter = crate::latency_trace::TraceContext::request("http-waiter");
        let NativeAdmission::Compile { ticket } = client.admit(
            Some(producer),
            &spec,
            crate::build_runtime::ActionMode::Reuse,
            &BTreeMap::new(),
        )?
        else {
            anyhow::bail!("expected compilation");
        };
        assert!(matches!(
            client.admit(
                Some(waiter),
                &spec,
                crate::build_runtime::ActionMode::Reuse,
                &BTreeMap::new()
            )?,
            NativeAdmission::InFlight {
                producer: Some(observed), ..
            } if observed == producer
        ));
        let mut wrong_spec = spec.clone();
        wrong_spec.command.arguments.push(b"changed".to_vec());
        assert!(client.schedule(ticket, wrong_spec).is_err());
        let allocation = client.schedule(ticket, spec.clone())?;
        assert!(matches!(allocation, ScheduleReply::Assigned(_)));
        assert_eq!(client.schedule(ticket, spec.clone())?, allocation);
        // Execution and submission share the certificate type, but the
        // assigned executor cannot impersonate the origin of this action.
        let executor_as_origin = make_client(url, "worker-token")?;
        assert!(executor_as_origin.status(ticket).is_err());
        assert!(executor_as_origin.close(ticket).is_err());
        assert!(executor_as_origin.renew(ticket).is_err());
        assert!(executor_as_origin.schedule(ticket, spec.clone()).is_err());
        client.status(ticket)?;
        assert_eq!(
            worker_client.renew(ticket)?.valid_for,
            limits().idle_timeout
        );
        worker_client.verify_execution(ticket, &spec)?;
        let mut wrong = spec.clone();
        wrong.command.arguments.push(b"changed".to_vec());
        assert!(worker_client.verify_execution(ticket, &wrong).is_err());
        assert!(wrong_job.verify_execution(ticket, &spec).is_err());
        client.close_tree(offer.ticket)?;
        for rejected in [client.renew(ticket), wrong_job.renew(ticket)] {
            let error = rejected.unwrap_err();
            assert_eq!(
                error.downcast_ref::<crate::build_runtime::wire::LeaseRenewalFailure>(),
                Some(&crate::build_runtime::wire::LeaseRenewalFailure::Unauthorized)
            );
        }

        Ok((ticket, spec))
    }

    fn verify_negotiation(
        &self,
        ticket: crate::build_runtime::wire::Ticket,
        blob: BlobRef,
        bytes: &[u8],
        output: &ResultManifest,
    ) -> Result<()> {
        let (url, client, worker_client, wrong_job, sessions, observations, network) = (
            self.endpoint,
            &self.client,
            &self.worker_client,
            &self.wrong_job,
            self.sessions,
            self.observations,
            self.network,
        );
        worker_client.begin(ticket, output.clone())?;
        assert_eq!(client.status(ticket)?, NativeStatus::Compiling);
        assert_eq!(
            sessions.status_with_preview(ticket, true)?,
            NativeStatus::Negotiated(output.clone())
        );
        assert_eq!(
            sessions.authorize_blob_sources(ticket, Publisher::Client, &[blob])?,
            vec![Some(url.worker.current()?.id()?)]
        );
        assert!(
            sessions
                .authorize_blob_sources(
                    ticket,
                    Publisher::Client,
                    &[BlobRef {
                        size: blob.size + 1,
                        ..blob
                    }]
                )
                .is_err()
        );
        assert!(
            wrong_job
                .commit(ticket, Duration::from_secs(300), None)
                .is_err()
        );
        let owner = url.worker.current()?.id()?;
        assert_eq!(
            *observations.lock().unwrap(),
            vec![(owner, JobId(42), Observation::Negotiated)]
        );
        let forged_offer = crate::build_runtime::wire::RoutedTreeOffer {
            ticket,
            id: crate::build_runtime::TreeId([0; 32]),
            missing: vec![blob],
            worker: owner,
            routes: url.worker_routes.clone(),
        };
        assert!(
            wrong_job
                .upload(&forged_offer, blob, Cursor::new(bytes.to_vec()))
                .is_err()
        );
        assert!(
            worker_client
                .upload(&forged_offer, blob, Cursor::new(vec![0; bytes.len()]))
                .is_err()
        );
        verify_peer_delivery(url, client, ticket, blob, bytes, network)?;
        Ok(())
    }

    fn verify_commit(
        &self,
        ticket: crate::build_runtime::wire::Ticket,
        blob: BlobRef,
        bytes: &[u8],
        output: &ResultManifest,
    ) -> Result<()> {
        let (url, client, worker_client, sessions, observations, network) = (
            self.endpoint,
            &self.client,
            &self.worker_client,
            self.sessions,
            self.observations,
            self.network,
        );
        let owner = url.worker.current()?.id()?;
        let forged_offer = crate::build_runtime::wire::RoutedTreeOffer {
            ticket,
            id: crate::build_runtime::TreeId([0; 32]),
            missing: vec![blob],
            worker: owner,
            routes: url.worker_routes.clone(),
        };
        assert!(
            worker_client
                .upload(&forged_offer, blob, Cursor::new(bytes.to_vec()))
                .is_err()
        );
        publish_fixture_result(&url.worker_store, output, &[(blob, bytes)])?;
        let retention = Duration::from_millis(299_123);
        assert_eq!(&worker_client.commit(ticket, retention, None)?, output);
        assert_eq!(
            sessions.authorize_blob_sources(ticket, Publisher::Client, &[blob])?,
            vec![Some(owner)]
        );
        assert!(
            sessions
                .authorize_blob_sources(
                    ticket,
                    Publisher::Client,
                    &[BlobRef {
                        size: blob.size + 1,
                        ..blob
                    }]
                )
                .is_err()
        );
        assert!(
            sessions
                .authorize_blob_sources(ticket, Publisher::Client, &[])
                .is_err()
        );
        let transport = url.transport(&url.client)?;
        let source_request = |blobs: Vec<BlobRef>| -> Result<wreq::Response> {
            Ok(crate::http_client::io_runtime()?.block_on(
                transport
                    .request(http::Method::POST, "/api/v5/native/client/blob_sources")?
                    .header("Content-Type", "application/octet-stream")
                    .body(codec().encode(&BlobSourceRequest { ticket, blobs })?)
                    .timeout(Duration::from_secs(10))
                    .send(),
            )?)
        };
        assert_eq!(source_request(vec![blob])?.status(), http::StatusCode::OK);
        assert!(
            !source_request(vec![BlobRef {
                size: blob.size + 1,
                ..blob
            }])?
            .status()
            .is_success()
        );
        assert_eq!(
            *observations.lock().unwrap(),
            vec![
                (owner, JobId(42), Observation::Negotiated),
                (
                    owner,
                    JobId(42),
                    Observation::Committed(output.clone(), retention)
                )
            ]
        );
        assert_eq!(client.status(ticket)?, NativeStatus::Ready(output.clone()));
        verify_peer_delivery(url, client, ticket, blob, bytes, network)?;
        let mut downloaded = Vec::new();
        client.download_result(ticket, blob, &mut downloaded)?;
        assert_eq!(downloaded, bytes);
        verify_compressed_download(client, ticket, blob, bytes)?;
        Ok(())
    }

    fn verify_delivery_metrics(&self, ticket: crate::build_runtime::wire::Ticket) {
        let (client, worker_client, network) = (&self.client, &self.worker_client, self.network);
        let measured = network.snapshot();
        assert_eq!(
            measured
                .receive
                .peers
                .values()
                .map(|peer| peer.body_bytes)
                .sum::<u64>(),
            0
        );
        assert_eq!(
            measured
                .send
                .peers
                .values()
                .map(|peer| peer.body_bytes)
                .sum::<u64>(),
            0
        );
        assert!(
            client
                .download_result(
                    ticket,
                    BlobRef {
                        id: ContentId::of(b"other"),
                        size: 5
                    },
                    Vec::new()
                )
                .is_err()
        );
        assert!(worker_client.status(ticket).is_err());
    }

    fn verify_recompute_comparison(
        &self,
        hit: crate::build_runtime::wire::Ticket,
        producer_ticket: crate::build_runtime::wire::Ticket,
        spec: &ExecutionSpec,
        manifest: &ResultManifest,
    ) -> Result<()> {
        use crate::build_runtime::wire::{
            ClientDeliveryRates, RecomputeQuoteReply, RecomputeQuoteRequest, RecomputeReserveReply,
            RecomputeReserveRequest,
        };
        let client = &self.client;
        let selected = spec.outputs.keys().cloned().collect();
        let comparison = RecomputeQuoteRequest {
            ticket: hit,
            spec: spec.clone(),
            missing: manifest.selected_blobs(&selected)?,
            selected,
            declared: BTreeMap::new(),
            receiver: ClientDeliveryRates::default(),
        };
        let mut invalid = comparison.clone();
        invalid.ticket = producer_ticket;
        assert!(client.quote_recompute(&invalid).is_err());
        invalid = comparison.clone();
        invalid.missing.clear();
        assert_eq!(
            client.quote_recompute(&invalid)?,
            RecomputeQuoteReply::Unavailable
        );
        invalid.missing.insert(ContentId::of(b"not an output"), 10);
        assert!(client.quote_recompute(&invalid).is_err());
        assert!(self.worker_client.quote_recompute(&comparison).is_err());
        let RecomputeQuoteReply::Quote { token, quote } = client.quote_recompute(&comparison)?
        else {
            anyhow::bail!("expected a read-only alternate worker quote");
        };
        assert_eq!(quote.worker, ServerId::from_digest([9; 32]));
        assert_ne!(quote.worker, quote.witness.producer());
        let mut reservation = RecomputeReserveRequest {
            hit,
            token,
            quote,
            max_cost: quote.cost,
            trace: None,
        };
        let timeout = Duration::from_secs(5);
        let mut slot = Reservation::open(client, timeout)?;
        assert_eq!(
            slot.reserve_recompute(&reservation, timeout)?,
            RecomputeReserveReply::Unavailable
        );
        reservation.max_cost += Duration::from_secs(1);
        let RecomputeReserveReply::Reserved(recompute) =
            slot.reserve_recompute(&reservation, timeout)?
        else {
            anyhow::bail!("expected an exclusive adaptive reservation");
        };
        assert_eq!(
            slot.reserve_recompute(&reservation, timeout)?,
            RecomputeReserveReply::Reserved(recompute),
        );
        let mut competing = reservation.clone();
        competing.max_cost += Duration::from_secs(1);
        assert!(slot.reserve_recompute(&competing, timeout).is_err());
        let competitor = Reservation::open(client, timeout)?;
        assert_eq!(
            competitor.reserve_recompute(&competing, timeout)?,
            RecomputeReserveReply::Unavailable
        );
        drop(competitor);
        assert_eq!(client.status(hit)?, NativeStatus::Ready(manifest.clone()));
        slot.transfer(recompute)?;
        client.close(recompute)?;
        let mut slot = Reservation::open(client, timeout)?;
        assert_eq!(
            slot.reserve_recompute(&reservation, timeout)?,
            RecomputeReserveReply::Unavailable
        );
        let RecomputeQuoteReply::Quote { token, quote } = client.quote_recompute(&comparison)?
        else {
            anyhow::bail!("closing the unused ticket must permit a fresh comparison");
        };
        reservation.token = token;
        reservation.quote = quote;
        let RecomputeReserveReply::Reserved(retry) =
            slot.reserve_recompute(&reservation, timeout)?
        else {
            anyhow::bail!("closing the unused ticket must release the compile flight");
        };
        assert_ne!(retry, recompute);
        slot.transfer(retry)?;
        client.close(retry)?;
        Ok(())
    }

    fn verify_hit(
        &self,
        ticket: crate::build_runtime::wire::Ticket,
        spec: &ExecutionSpec,
        output: &ResultManifest,
    ) -> Result<()> {
        let (client, sessions) = (&self.client, self.sessions);
        let NativeAdmission::Hit {
            ticket: hit,
            manifest,
            ..
        } = client.admit(
            None,
            spec,
            crate::build_runtime::ActionMode::Reuse,
            &BTreeMap::new(),
        )?
        else {
            anyhow::bail!("expected stored hit");
        };
        assert_eq!(&manifest, output);
        self.verify_recompute_comparison(hit, ticket, spec, &manifest)?;
        client.close(ticket)?;
        client.close(hit)?;

        assert_eq!(sessions.results().stats()?.entries, 1);
        Ok(())
    }
}

fn admit_empty_action(
    client: &NativeCacheClient,
    early: bool,
) -> Result<(
    crate::build_runtime::wire::Ticket,
    crate::build_runtime::wire::Ticket,
)> {
    let root = TreeManifest {
        root: TreeMetadata {
            mode: 0o755,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        },
        entries: BTreeMap::new(),
    };
    let offered = client.offer_tree(&root)?;
    client.commit_tree(offered.ticket)?;
    let mut spec = action(&root)?;
    if early {
        spec.early_outputs.insert("obj".into());
    }
    let NativeAdmission::Compile { ticket } = client.admit(
        None,
        &spec,
        crate::build_runtime::ActionMode::Reuse,
        &BTreeMap::new(),
    )?
    else {
        anyhow::bail!("expected native compile");
    };
    assert!(matches!(
        client.schedule(ticket, spec)?,
        ScheduleReply::Assigned(_)
    ));
    Ok((ticket, offered.ticket))
}

#[test]
fn http_early_receipt_retains_bytes_independently_of_action() -> Result<()> {
    use crate::build_runtime::wire::EarlyArtifactReceipt;
    with_native_service(|endpoint, _, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let worker = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let (ticket, offered) = admit_empty_action(&client, true)?;
        let group = client.open_retention()?;
        let bytes = b"early metadata";
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let receipt = EarlyArtifactReceipt {
            name: "obj".into(),
            blob,
            mode: 0o644,
        };
        let tree = NativeStore::blob_retention_manifest(blob)?;
        let staged = endpoint.worker_store.stage_expected(blob, &bytes[..])?;
        let lease = endpoint
            .worker_store
            .publish_tree_pinned(&tree, vec![staged])?;
        assert!(
            crate::http_client::io_runtime()?
                .block_on(
                    worker
                        .clone()
                        .for_worker(JobId(43))
                        .publish_early_artifact(ticket, receipt.clone())
                )
                .is_err()
        );
        let observed =
            observe_delayed_early_receipt(endpoint, &worker, ticket, group, receipt.clone())?;
        assert_eq!(observed, Some(receipt));
        assert_eq!(client.status(ticket)?, NativeStatus::Compiling);
        drop(lease);
        worker.fail(ticket)?;
        client.close(ticket)?;
        let mut actual = Vec::new();
        client
            .download_retained(group, blob)?
            .read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
        client.close_retention(group)?;
        client.close_tree(offered)?;
        Ok(())
    })
}

// A passive watch has the action's lifetime, not the short RPC deadline.
fn observe_delayed_early_receipt(
    endpoint: &TestEndpoint,
    worker: &NativeCacheClient,
    ticket: Ticket,
    group: Ticket,
    receipt: crate::build_runtime::wire::EarlyArtifactReceipt,
) -> Result<Option<crate::build_runtime::wire::EarlyArtifactReceipt>> {
    let watcher = NativeCacheClient::new(
        &endpoint.url,
        crate::dist::cluster::PeerTransport::new(Arc::clone(&endpoint.client)),
        Duration::from_millis(25),
        1024 * 1024,
    )?;
    let worker = worker.clone();
    crate::http_client::io_runtime()?.block_on(async {
        let (observed, published) = tokio::join!(
            watcher.retain_early_artifact(group, ticket, "obj", Duration::from_secs(5)),
            async move {
                // Deliberately exceed the ordinary RPC budget while the
                // action is still live, then publish through the worker API.
                tokio::time::sleep(Duration::from_millis(100)).await;
                worker.publish_early_artifact(ticket, receipt).await
            }
        );
        assert!(published?);
        observed
    })
}

fn publish_append_fixture(
    endpoint: &TestEndpoint,
    client: &NativeCacheClient,
    worker: &NativeCacheClient,
    spec: &ExecutionSpec,
    bytes: &[u8],
    mode: ActionMode,
) -> Result<ResultManifest> {
    let NativeAdmission::Compile { ticket } = client.admit(None, spec, mode, &BTreeMap::new())?
    else {
        anyhow::bail!("fixture compile not admitted");
    };
    assert!(matches!(
        client.schedule(ticket, spec.clone())?,
        ScheduleReply::Assigned(_)
    ));
    let blob = BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    };
    let result = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([(
            "obj".into(),
            Artifact::AppendFile {
                blob,
                mode: Some(0o644),
            },
        )]),
        stdout: None,
        stderr: None,
    };
    worker.begin(ticket, result.clone())?;
    publish_fixture_result(&endpoint.worker_store, &result, &[(blob, bytes)])?;
    assert_eq!(worker.commit(ticket, Duration::ZERO, None)?, result);
    client.close(ticket)?;
    Ok(result)
}

#[test]
fn exact_test_reuse_releases_wrong_hit_before_failed_refresh() -> Result<()> {
    use crate::{
        build_runtime::{
            ActionFingerprint, MappedTree, OutputKind,
            test_runtime::{TestAttempt, TestCase, TestId, TestInventory, TestReuse},
        },
        dist::native::{NativeBuildPolicy, NativeTestAction},
    };
    with_native_service(|endpoint, sessions, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let worker = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let root = MappedTree::new(TreeMetadata {
            mode: 0o755,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        })
        .prepare()?;
        let offered = client.offer_tree(root.manifest())?;
        client.commit_tree(offered.ticket)?;
        let mut spec = action(root.manifest())?;
        spec.outputs.get_mut("obj").context("missing output")?.kind = OutputKind::AppendFile;
        let id = TestId {
            binary: "fixture".into(),
            name: "exact-reuse".into(),
        };
        let case = TestCase::new(id.clone(), &spec, TestReuse::Exact)?;
        let scope = ActionFingerprint {
            schema: "test-reuse-fixture".into(),
            components: BTreeMap::from([("fixture".into(), ContentId::of(b"test-reuse"))]),
        };
        let first = TestInventory::new(
            &scope,
            TestAttempt {
                run: ContentId::of(b"first"),
                source: root.id(),
            },
            [case.clone()],
        )?;
        let publish = |bytes: &[u8], mode| {
            publish_append_fixture(endpoint, &client, &worker, &spec, bytes, mode)
        };
        let initial = publish(b"baseline", ActionMode::Reuse)?;
        let baseline =
            first.merge([first.shard([first.record(&id, case.action(), true, initial)?])?])?;
        let _updated = publish(b"incompatible", ActionMode::Refresh)?;
        endpoint
            .reject_schedule
            .store(true, std::sync::atomic::Ordering::Release);
        let before = sessions.admission_stats();
        let directory = tempfile::tempdir()?;
        let output = directory.path().join("append");
        std::fs::write(&output, b"sentinel")?;
        let second = TestInventory::new(
            &scope,
            TestAttempt {
                run: ContentId::of(b"second"),
                source: root.id(),
            },
            [case],
        )?;
        let result = client.run_test(
            NativeTestAction {
                inventory: &second,
                test: &id,
                baseline: Some(&baseline),
                force_full: false,
                spec: &spec,
                inputs: &[root],
                destinations: &BTreeMap::from([("obj".into(), output.clone())]),
            },
            &NativeBuildPolicy {
                mode: ActionMode::Reuse,
                timeout: Duration::from_secs(10),
                renewal_interval: Duration::from_secs(1),
                max_result_bytes: limits().max_result_bytes,
                delivery_umask: None,
                relocate_split_dwarf: false,
                gcov_delivery: None,
                planned_dep_info: None,
            },
        );
        let Err(error) = result else {
            anyhow::bail!("fixture must refuse fresh execution")
        };
        assert!(
            format!("{error:#}").contains("fixture allocation refused"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(output)?, b"sentinel");
        let after = sessions.admission_stats();
        assert_eq!(after.hits, before.hits + 1);
        assert_eq!(after.refreshes, before.refreshes + 1);
        Ok(())
    })
}

fn scheduler_body_bytes(network: &NetworkMeter) -> u64 {
    let snapshot = network.snapshot();
    snapshot
        .receive
        .peers
        .values()
        .chain(snapshot.send.peers.values())
        .map(|peer| peer.body_bytes)
        .sum()
}

#[test]
fn incomplete_worker_closure_cannot_commit_and_retained_results_are_direct() -> Result<()> {
    with_native_service(|endpoint, sessions, network, _| {
        let disk_before = endpoint.catalog_file_bytes()?;
        let traffic_before = scheduler_body_bytes(network);
        let client = make_client(endpoint, "client-token")?;
        let worker = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let (ticket, offered) = admit_empty_action(&client, false)?;
        let blob = |bytes: &[u8]| BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        // Incompressible data distinguishes metadata-only operation from a
        // scheduler payload cache even when the latter compresses its files.
        let mut bytes = vec![0; 8 * 1024 * 1024];
        blake3::Hasher::new().finalize_xof().fill(&mut bytes);
        let (object, stdout, stderr) = (blob(&bytes), blob(b"stdout"), blob(b"stderr"));
        let manifest = ResultManifest {
            exit_code: 0,
            outputs: BTreeMap::from([(
                "obj".into(),
                Artifact::File {
                    blob: object,
                    mode: Some(0o644),
                },
            )]),
            stdout: Some(stdout),
            stderr: Some(stderr),
        };
        let incomplete = ResultManifest {
            stderr: None,
            stdout: None,
            ..manifest.clone()
        };
        publish_fixture_result(
            &endpoint.worker_store,
            &incomplete,
            &[(object, bytes.as_slice())],
        )?;
        worker.begin(ticket, manifest.clone())?;
        assert!(worker.commit(ticket, Duration::ZERO, None).is_err());
        assert_eq!(client.status(ticket)?, NativeStatus::Failed);
        assert_eq!(sessions.results().stats()?.entries, 0);
        client.close(ticket)?;
        client.close_tree(offered)?;
        let (ticket, offered) = admit_empty_action(&client, false)?;
        publish_fixture_result(
            &endpoint.worker_store,
            &manifest,
            &[
                (object, bytes.as_slice()),
                (stdout, b"stdout"),
                (stderr, b"stderr"),
            ],
        )?;
        worker.begin(ticket, manifest.clone())?;
        worker.begin(ticket, manifest.clone())?;
        assert_eq!(worker.commit(ticket, Duration::ZERO, None)?, manifest);
        worker.begin(ticket, manifest.clone())?;
        assert_eq!(worker.commit(ticket, Duration::ZERO, None)?, manifest);
        let group = client.open_retention()?;
        client.retain_result(group, ticket, manifest.id()?)?;
        client.close(ticket)?;
        for (reference, expected) in [
            (object, bytes.as_slice()),
            (stdout, b"stdout"),
            (stderr, b"stderr"),
        ] {
            let mut actual = Vec::new();
            client
                .download_retained(group, reference)?
                .read_to_end(&mut actual)?;
            assert_eq!(&actual, expected);
        }
        client.close_retention(group)?;
        client.close_tree(offered)?;

        let disk_growth = endpoint.catalog_file_bytes()?.saturating_sub(disk_before);
        let traffic_growth = scheduler_body_bytes(network).saturating_sub(traffic_before);
        assert!(
            disk_growth < object.size / 4,
            "scheduler stored result payload: {disk_growth} bytes"
        );
        assert!(
            traffic_growth < object.size / 4,
            "scheduler relayed result payload: {traffic_growth} bytes"
        );
        let stats = sessions.results().stats()?;
        assert_eq!(stats.entries, 1);
        assert!(stats.metadata_bytes <= stats.metadata_limit);
        Ok(())
    })
}

#[test]
fn raw_physical_transport_preserves_original_magic_prefixed_bytes() -> Result<()> {
    use std::io::{Seek, Write};

    with_native_service(|url, _, _, _| {
        let client = make_client(url, "client-token")?;
        let original = b"SC-CAS-ZSTD-0002an-original-uncompressed-package-blob";
        let blob = BlobRef {
            id: ContentId::of(original),
            size: u64::try_from(original.len())?,
        };
        let root = TreeMetadata {
            mode: 0o755,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        };
        let manifest = TreeManifest {
            root,
            entries: BTreeMap::from([(
                crate::build_runtime::TreePath::new(b"obj".to_vec())?,
                crate::build_runtime::TreeEntry::File {
                    blob,
                    metadata: TreeMetadata {
                        mode: 0o644,
                        ..root
                    },
                },
            )]),
        };
        let offer = client.offer_tree(&manifest)?;
        assert_eq!(offer.missing, vec![blob]);
        let mut raw = tempfile::tempfile()?;
        raw.write_all(original)?;
        raw.rewind()?;
        client.upload_stored_file(&offer, blob, crate::build_runtime::BlobEncoding::Raw, raw)?;
        assert_eq!(client.commit_tree(offer.ticket)?, manifest.id()?);
        let mut received = Vec::new();
        url.worker_store
            .lookup_tree(manifest.id()?)?
            .context("worker tree absent")?
            .open_decoded(blob.id)?
            .read_to_end(&mut received)?;

        assert_eq!(received, original);
        client.close_tree(offer.ticket)?;
        Ok(())
    })
}

#[test]
fn full_width_blob_reference_reaches_authenticated_content_lookup() -> Result<()> {
    let blob = BlobRef {
        id: ContentId::of(b"not present"),
        size: u64::MAX,
    };
    let address = "127.0.0.1:0".parse()?;
    let authorizer = super::super::JWTJobAuthorizer::boxed(
        &[7; super::super::JWT_KEY_LENGTH],
        &crate::dist::ServerNonce(1),
    )?;
    let body = codec().encode(&blob)?;
    for (path, original) in [
        (crate::dist::http::paths::WORKER_BLOB, false),
        (crate::dist::http::paths::WORKER_ARCHIVE, true),
    ] {
        let token = authorizer
            .generate_blob_token(blob, BlobRecipient::Node(ServerId::from_digest([1; 32])))?;
        let request = Request::fake_http_from(
            address,
            "POST",
            path,
            vec![("Authorization".into(), format!("Bearer {token}"))],
            body.clone(),
        );
        let mut opened = false;
        let response = serve_peer_content(
            &request,
            &*authorizer,
            None,
            |actual| {
                assert_eq!(actual, blob);
                opened = true;
                Ok(None)
            },
            original,
        )?;
        drop(request);
        assert!(opened);
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    Ok(())
}

#[test]
fn metadata_is_bounded_and_rejects_trailing_bytes() -> Result<()> {
    let status = StatusRequest {
        ticket: crate::build_runtime::wire::Ticket([7; 32]),
        preview: true,
    };
    let bytes = codec().encode(&status)?;
    let len = bytes.len();
    let address = "127.0.0.1:0".parse()?;
    let request = |body| {
        Request::fake_http_from(
            address,
            "POST",
            "/api/v5/native/client/status",
            Vec::new(),
            body,
        )
    };
    let decoded: StatusRequest = metadata(&request(bytes.clone()), len)?;
    assert_eq!(decoded.ticket, status.ticket);
    assert_eq!(decoded.preview, status.preview);
    assert!(metadata::<StatusRequest>(&request(bytes.clone()), len - 1).is_err());
    let mut trailing = bytes;
    trailing.push(0);
    assert!(metadata::<StatusRequest>(&request(trailing), len + 1).is_err());
    let header = UploadHeader {
        ticket: crate::build_runtime::wire::Ticket([7; 32]),
        blob: BlobRef {
            id: ContentId::of(b"abc"),
            size: 3,
        },
        encoding: crate::build_runtime::BlobEncoding::ZstdChunks as u8,
    };
    let encoded = header.to_wire();
    assert_eq!(encoded.len(), 73);
    assert_eq!(UploadHeader::from_wire(encoded)?, header);
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "requires Linux Bubblewrap and ldd"]
fn native_action_transfers_inputs_executes_and_retains_worker_result() -> Result<()> {
    with_native_service(|url, sessions, _network, _observations| {
        let directory = tempfile::tempdir()?;
        let sender = NativeStore::open(&directory.path().join("sender"))?;
        let worker_store = url.worker_store.clone();
        let (root, source) = shell_fixture_trees(&sender, directory.path())?;
        let client = make_client(url, "client-token")?;
        let worker = make_client(url, "worker-token")?.for_worker(JobId(42));
        let root_pin = client.push_tree(
            root.manifest(),
            |id| root.open_decoded(id),
            Duration::from_secs(1),
        )?;
        let source_pin = client.push_tree(
            source.manifest(),
            |id| source.open_decoded(id),
            Duration::from_secs(1),
        )?;
        let mut spec = action(root.manifest())?;
        spec.mounts
            .insert(BuildPath::new(b"/src".to_vec())?, source.id());
        spec.command.arguments = vec![b"-c".to_vec(), b"IFS= read -r data < /src/input; printf '%s' \"$data\" > /out/obj; printf diagnostic >&2; printf stdout".to_vec()];
        let NativeAdmission::Compile { ticket } = client.admit(
            None,
            &spec,
            crate::build_runtime::ActionMode::Reuse,
            &BTreeMap::new(),
        )?
        else {
            anyhow::bail!("expected native compilation");
        };
        assert!(matches!(
            client.schedule(ticket, spec.clone())?,
            ScheduleReply::Assigned(_)
        ));
        client.close_tree(root_pin)?;
        client.close_tree(source_pin)?;
        // Grace accounts physical allocation, not the 28 logical result bytes.
        let artifact_grace =
            crate::dist::native::ArtifactGrace::new(Duration::from_secs(300), 1024 * 1024)?;
        let result = execute_shell_fixture(
            &worker,
            &worker_store,
            &spec,
            ticket,
            directory.path(),
            &artifact_grace,
            &root
                .blobs()
                .iter()
                .chain(source.blobs())
                .map(|(&id, &size)| (id, size))
                .collect(),
        )?;
        let manifest = result
            .successful_result()
            .context("native execution failed")?;
        assert_eq!(
            client.status(ticket)?,
            NativeStatus::Ready(manifest.clone())
        );
        verify_shell_fixture_output(&client, ticket, manifest)?;
        assert_eq!(worker_store.stats()?.actions, 1);
        let key = spec.action_request()?.action_fingerprint()?.key()?;
        assert_eq!(
            worker_store.evict(key)?,
            crate::build_runtime::Eviction::Pinned
        );
        assert_eq!(
            worker_store
                .lookup(key)?
                .context("worker output missing")?
                .manifest(),
            manifest
        );

        assert_eq!(sessions.results().stats()?.entries, 1);
        let NativeAdmission::Hit {
            ticket: hit,
            manifest: cached,
            ..
        } = client.admit(
            None,
            &spec,
            crate::build_runtime::ActionMode::Reuse,
            &BTreeMap::new(),
        )?
        else {
            anyhow::bail!("expected cache hit");
        };
        assert_eq!(&cached, manifest);
        client.close(ticket)?;
        client.close(hit)?;
        Ok(())
    })
}

#[cfg(target_os = "linux")]
fn verify_shell_fixture_output(
    client: &NativeCacheClient,
    ticket: crate::build_runtime::wire::Ticket,
    manifest: &ResultManifest,
) -> Result<()> {
    let mut bytes = Vec::new();
    let Artifact::File { blob, .. } = &manifest.outputs["obj"] else {
        anyhow::bail!("expected file output");
    };
    client.download_result(ticket, *blob, &mut bytes)?;
    assert_eq!(bytes, b"hello native");
    bytes.clear();
    client.download_result(
        ticket,
        manifest.stderr.context("missing diagnostics")?,
        &mut bytes,
    )?;
    assert_eq!(bytes, b"diagnostic");
    bytes.clear();
    client.download_result(
        ticket,
        manifest.stdout.context("missing stdout")?,
        &mut bytes,
    )?;
    assert_eq!(bytes, b"stdout");
    Ok(())
}

#[cfg(target_os = "linux")]
fn shell_fixture_trees(
    sender: &NativeStore,
    directory: &std::path::Path,
) -> Result<(
    crate::build_runtime::TreeLease,
    crate::build_runtime::TreeLease,
)> {
    use std::{fs, process::Command};
    let root = directory.join("root");
    for name in ["bin", "out", "tmp", "proc", "dev", "src"] {
        fs::create_dir_all(root.join(name))?;
    }
    fs::copy("/bin/sh", root.join("bin/tool"))?;
    let dependencies = Command::new("ldd").arg("/bin/sh").output()?;
    ensure!(
        dependencies.status.success(),
        "cannot determine shell dependencies"
    );
    for line in std::str::from_utf8(&dependencies.stdout)?.lines() {
        if let Some(path) = line.split_whitespace().find(|part| part.starts_with('/')) {
            let destination = root.join(path.strip_prefix('/').context("library path")?);
            fs::create_dir_all(destination.parent().context("library parent")?)?;
            fs::copy(path, destination)?;
        }
    }
    let root = sender.capture_tree(&root)?;
    let source = directory.join("source");
    fs::create_dir(&source)?;
    fs::write(source.join("input"), b"hello native\n")?;
    let source = sender.capture_tree(&source)?;
    Ok((root, source))
}

#[cfg(target_os = "linux")]
fn execute_shell_fixture(
    worker: &NativeCacheClient,
    worker_store: &NativeStore,
    spec: &ExecutionSpec,
    ticket: crate::build_runtime::wire::Ticket,
    directory: &std::path::Path,
    artifact_grace: &crate::dist::native::ArtifactGrace,
    input_blobs: &crate::dist::NativeInputBlobs,
) -> Result<crate::build_runtime::CapturedExecution> {
    use crate::{
        build_runtime::{ExecutionPhase, ExecutionPolicy},
        dist::native::WorkerExecutionEvent,
    };
    let policy = ExecutionPolicy {
        platform: spec.platform,
        bubblewrap: "/usr/bin/bwrap".into(),
        scratch: directory.into(),
        timeout: Duration::from_secs(10),
        max_result_bytes: 1024,
        compiler_cgroup: None,
    };
    let transport = crate::dist::native::PackageTransportTracker::new(
        crate::build_runtime::wire::WorkerTiming::default(),
    )?;
    let execution_queue = crate::dist::execution_queue::ExecutionQueue::new(1);
    let delivery = crate::dist::native::WorkerDelivery {
        renewal_interval: Duration::from_secs(1),
        package_import: None,
        package_origins: None,
        transport: &transport,
        owner_leases: &Arc::new(crate::build_runtime::OwnerLeases::new(
            worker_store.clone(),
            Duration::from_secs(60),
            1024 * 1024,
        )?),
        execution_queue: &execution_queue,
        artifact_grace,
    };
    let busy = execution_queue.acquire(|| Ok(()))?;
    let prepared = crate::http_client::io_runtime()?.block_on(worker.prepare_on_worker(
        ticket,
        spec,
        worker_store,
        &policy,
        delivery,
        crate::dist::native::WorkerPreparation {
            trace_parent: None,
            cancelled: tokio_util::sync::CancellationToken::new(),
            input_totals: crate::dist::NativeInputTotals::from_blobs(input_blobs),
            on_progress: &mut |_| {},
            on_authorized: || std::future::ready(Ok(())),
        },
    ))?;
    assert_eq!(execution_queue.active(), 1);
    drop(busy);
    let mut events = Vec::new();
    let completed = prepared.execute(worker_store, &policy, delivery, |event| {
        assert_eq!(execution_queue.active(), 1);
        events.push(event);
    });
    assert_eq!(execution_queue.active(), 0);
    assert_eq!(events.first(), Some(&WorkerExecutionEvent::Admitted));
    assert_eq!(
        events.get(1),
        Some(&WorkerExecutionEvent::Sandbox(ExecutionPhase::Preparation))
    );
    assert_eq!(
        events
            .iter()
            .filter(|&&event| event == WorkerExecutionEvent::Admitted)
            .count(),
        1
    );
    crate::http_client::io_runtime()?.block_on(completed.publish(worker_store, &policy, &transport))
}

#[tokio::test]
async fn physical_blob_response_preserves_content_and_reuses_encoded_files() -> Result<()> {
    use std::io::{Seek as _, Write as _};
    let request = Request::fake_http_from(
        "127.0.0.1:1".parse()?,
        "POST",
        "/test",
        Vec::new(),
        Vec::new(),
    );
    let compressible = vec![b'Z'; 256 * 1024];
    let noise: Vec<u8> = (0..8192_u64)
        .flat_map(|i| *blake3::hash(&i.to_le_bytes()).as_bytes())
        .collect();
    for original in [compressible, noise] {
        let blob = BlobRef {
            id: ContentId::of(&original),
            size: u64::try_from(original.len())?,
        };
        let mut raw = tempfile::tempfile()?;
        raw.write_all(&original)?;
        raw.rewind()?;
        let response = physical_blob_response(&request, raw, BlobEncoding::Raw, None)?;
        assert_eq!(response.headers()["X-Sccache-CAS-Encoding"], "zstd-chunks");
        assert!(
            !response
                .headers()
                .contains_key(http::header::CONTENT_LENGTH)
        );
        let bytes = axum::body::to_bytes(response.into_body(), 512 * 1024).await?;
        let size = u64::try_from(bytes.len())?;
        let stream = std::io::Cursor::new(bytes);
        let mut encoded = tempfile::tempfile()?;
        let mut decoded = Vec::new();
        crate::build_runtime::transfer_native_blob(
            stream,
            &mut encoded,
            &mut decoded,
            blob,
            BlobEncoding::ZstdChunks,
        )?;
        assert_eq!(decoded, original);
        encoded.rewind()?;
        let response = physical_blob_response(&request, encoded, BlobEncoding::ZstdChunks, None)?;
        let reused_size = response.headers()[http::header::CONTENT_LENGTH]
            .to_str()?
            .parse::<u64>()?;
        assert_eq!(size, reused_size);
        let bytes = axum::body::to_bytes(response.into_body(), 512 * 1024).await?;
        assert_eq!(u64::try_from(bytes.len())?, reused_size);
        let stream = std::io::Cursor::new(bytes);
        let mut decoded = Vec::new();
        crate::build_runtime::transfer_native_blob(
            stream,
            std::io::sink(),
            &mut decoded,
            blob,
            BlobEncoding::ZstdChunks,
        )?;
        assert_eq!(decoded, original);
    }
    drop(request);
    Ok(())
}

fn replace_expired_http_offer(
    endpoint: &TestEndpoint,
    client: &NativeCacheClient,
    ticket: Ticket,
    input: crate::build_runtime::wire::InputDemand,
    offer: &crate::build_runtime::wire::RoutedTreeOffer,
    bytes: &[u8],
) -> Result<crate::build_runtime::wire::RoutedTreeOffer> {
    use crate::build_runtime::wire::InputPoll;
    let missing = input.blob;
    // A worker-side lease can disappear while the scheduler's last
    // positive proof is still live. Verify the actual HTTP rejection
    // with a complete metadata-only request: a streaming upload can
    // instead observe an interruption when the unread body is dropped.
    endpoint.ingress.release(offer.ticket)?;
    let header = UploadHeader {
        ticket: offer.ticket,
        blob: missing,
        encoding: BlobEncoding::Raw as u8,
    }
    .to_wire()
    .to_vec();
    let rejected = crate::http_client::io_runtime()?.block_on(
        endpoint
            .worker_transport(&endpoint.client)?
            .request(http::Method::POST, "/api/v1/distserver/tree_upload")?
            .header("Content-Type", "application/octet-stream")
            .body(header)
            .send(),
    )?;
    assert_eq!(rejected.status(), http::StatusCode::GONE);
    let error = client
        .upload_origin_input(offer, missing, Cursor::new(bytes))
        .expect_err("retired worker ticket must reject the upload");
    assert!(
        crate::dist::native::lease_revoked(&error)
            || crate::dist::native::retryable_transport_error(&error),
        "unexpected upload failure: {error:#}"
    );
    let InputPoll::Demand {
        input: replacement_demand,
        offer: replacement,
    } = client.wait_input_for_test(ticket)?
    else {
        anyhow::bail!("missing replacement origin input");
    };
    assert_eq!(replacement_demand, input);
    assert_ne!(replacement.ticket, offer.ticket);
    assert_eq!(replacement.missing, [missing]);
    let error = client
        .complete_input(ticket, input, offer.ticket)
        .expect_err("old origin commit must not affect the replacement");
    assert!(crate::dist::native::lease_revoked(&error));
    Ok(*replacement)
}

struct LazyBackfillFixture {
    ticket: Ticket,
    read: Ticket,
    input: crate::build_runtime::wire::InputDemand,
    offer: Box<crate::build_runtime::wire::RoutedTreeOffer>,
    unused: BlobRef,
}

fn begin_lazy_backfill(
    endpoint: &TestEndpoint,
    client: &NativeCacheClient,
    worker: &NativeCacheClient,
    bytes: &[u8],
) -> Result<LazyBackfillFixture> {
    use crate::build_runtime::wire::{InputDemand, InputPoll};
    let missing = BlobRef {
        id: ContentId::of(bytes),
        size: u64::try_from(bytes.len())?,
    };
    let unused = BlobRef {
        id: ContentId::of(b"already on worker"),
        size: 17,
    };
    let (ticket, id, spec) = admit_lazy_input_fixture(client, missing, unused)?;
    assert!(matches!(
        client.schedule(ticket, spec)?,
        ScheduleReply::Assigned(_)
    ));
    let read = worker.open_tree(ticket, id)?;
    verify_pending_prefetch(endpoint, read.ticket, missing)?;
    let InputPoll::Demand { input, offer } = client.wait_input_for_test(ticket)? else {
        anyhow::bail!("missing routed origin input");
    };
    assert_eq!(
        input,
        InputDemand {
            tree: id,
            blob: missing
        }
    );
    Ok(LazyBackfillFixture {
        ticket,
        read: read.ticket,
        input,
        offer,
        unused,
    })
}

#[test]
fn lazy_admission_prefetch_and_origin_backfill_over_http() -> Result<()> {
    use crate::build_runtime::wire::InputPoll;
    with_native_service(|url, _, network, observations| {
        let client = make_client(url, "client-token")?;
        let worker = make_client(url, "worker-token")?.for_worker(JobId(42));
        let bytes = vec![0x5a; 512 * 1024 + 19];
        let LazyBackfillFixture {
            ticket,
            read,
            input,
            offer,
            unused,
        } = begin_lazy_backfill(url, &client, &worker, &bytes)?;
        let missing = input.blob;
        let offer = replace_expired_http_offer(url, &client, ticket, input, &offer, &bytes)?;
        let before = network
            .snapshot()
            .receive
            .peers
            .values()
            .map(|peer| peer.body_bytes)
            .sum::<u64>();
        client.upload_origin_input(&offer, missing, Cursor::new(&bytes))?;
        // A lost body acknowledgement can be recovered by observation
        // without reopening or transferring the verified stage.
        let InputPoll::Demand {
            input: replay,
            offer: observed,
        } = client.wait_input_for_test(ticket)?
        else {
            anyhow::bail!("missing staged input observation");
        };
        assert_eq!(replay, input);
        assert_eq!(observed.ticket, offer.ticket);
        assert_eq!(observed.missing, []);
        client.complete_input(ticket, input, offer.ticket)?;
        let mut actual = Vec::new();
        url.worker_store
            .open_available_blob(missing)?
            .context("missing worker input")?
            .read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
        assert_eq!(client.poll_input(ticket)?, InputPoll::Waiting);

        let after = network
            .snapshot()
            .receive
            .peers
            .values()
            .map(|peer| peer.body_bytes)
            .sum::<u64>();
        assert!(
            after.saturating_sub(before) < missing.size / 10,
            "scheduler received input payload"
        );
        assert!(url.worker_store.open_available_blob(unused)?.is_none());
        worker.close_tree_delivery(read)?;
        assert!(client.inputs_staged(ticket).is_err());
        assert!(
            make_client(url, "worker-token")?
                .for_worker(JobId(43))
                .inputs_staged(ticket)
                .is_err()
        );
        assert!(observations.lock().unwrap().is_empty());
        worker.inputs_staged(ticket)?;
        worker.inputs_staged(ticket)?;
        let owner = url.worker.current()?.id()?;
        assert_eq!(
            *observations.lock().unwrap(),
            vec![(owner, JobId(42), Observation::Staged)]
        );
        assert_eq!(client.wait_input_for_test(ticket)?, InputPoll::Complete);
        worker.fail(ticket)?;
        client.close(ticket)?;
        Ok(())
    })
}

fn input_commit_status(
    endpoint: &TestEndpoint,
    peer: &PeerCredentials,
    ticket: Ticket,
    input: crate::build_runtime::wire::InputDemand,
    remote: Ticket,
) -> Result<StatusCode> {
    let request = endpoint
        .transport(peer)?
        .request(http::Method::POST, "/api/v5/native/client/complete_input")?
        .header("Content-Type", "application/octet-stream")
        .body(codec().encode(&(ticket, input, remote))?);
    Ok(crate::http_client::io_runtime()?
        .block_on(request.send())?
        .status())
}

fn verify_input_commit_refusals(
    endpoint: &TestEndpoint,
    ticket: Ticket,
    input: crate::build_runtime::wire::InputDemand,
    remote: Ticket,
) -> Result<()> {
    let wrong = crate::build_runtime::wire::InputDemand {
        blob: BlobRef {
            size: input.blob.size + 1,
            ..input.blob
        },
        ..input
    };
    assert_eq!(
        input_commit_status(endpoint, &endpoint.client, ticket, wrong, remote)?,
        StatusCode::CONFLICT
    );
    assert_eq!(
        input_commit_status(endpoint, &endpoint.worker, ticket, input, remote)?,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        input_commit_status(endpoint, &endpoint.client, ticket, input, Ticket([0; 32]))?,
        StatusCode::GONE
    );
    Ok(())
}

fn replay_lost_worker_input_commit(
    endpoint: &TestEndpoint,
    client: &NativeCacheClient,
    ticket: Ticket,
    input: crate::build_runtime::wire::InputDemand,
    offer: &crate::build_runtime::wire::RoutedTreeOffer,
    bytes: &[u8],
) -> Result<()> {
    use crate::build_runtime::wire::InputPoll;
    let fault = &endpoint.input_commit_fault;
    let before = fault.uploads.load(Ordering::Acquire);
    client.upload_origin_input(offer, input.blob, Cursor::new(bytes))?;
    fault.lose_next_ack.store(true, Ordering::Release);
    let error = client
        .complete_input(ticket, input, offer.ticket)
        .err()
        .context("lost worker acknowledgement unexpectedly succeeded")?;
    assert_eq!(
        error
            .downcast_ref::<wreq::Error>()
            .and_then(wreq::Error::status),
        Some(StatusCode::GATEWAY_TIMEOUT)
    );
    assert!(crate::dist::native::retryable_transport_error(&error));
    assert!(fault.committed_before_ack.load(Ordering::Acquire));

    // Reobserve the exact offer, as the real input recovery path does.
    // The worker has the bytes already; only the acknowledgement replays.
    let InputPoll::Demand {
        input: replay,
        offer: observed,
    } = client.wait_input_for_test(ticket)?
    else {
        anyhow::bail!("missing committed input observation");
    };
    assert_eq!(replay, input);
    assert_eq!(observed.ticket, offer.ticket);
    assert!(observed.missing.is_empty());
    client.complete_input(ticket, replay, observed.ticket)?;
    assert_eq!(fault.uploads.load(Ordering::Acquire), before + 1);
    assert_eq!(
        endpoint
            .allocation_inputs
            .lock()
            .map_err(|_| anyhow::anyhow!("allocation inputs lock poisoned"))?
            .len(),
        1
    );
    let mut actual = Vec::new();
    endpoint
        .worker_store
        .open_available_blob(input.blob)?
        .context("missing durable worker input")?
        .read_to_end(&mut actual)?;
    assert_eq!(actual, bytes);
    Ok(())
}

#[test]
fn lost_worker_commit_ack_reuses_verified_input_over_http() -> Result<()> {
    use crate::build_runtime::wire::InputPoll;
    with_native_service(|endpoint, _, _, observations| {
        let client = make_client(endpoint, "client-token")?;
        let worker = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let bytes = vec![0x5b; 512 * 1024 + 19];
        let LazyBackfillFixture {
            ticket,
            read,
            input,
            offer,
            ..
        } = begin_lazy_backfill(endpoint, &client, &worker, &bytes)?;
        verify_input_commit_refusals(endpoint, ticket, input, offer.ticket)?;
        replay_lost_worker_input_commit(endpoint, &client, ticket, input, &offer, &bytes)?;
        worker.close_tree_delivery(read)?;
        worker.inputs_staged(ticket)?;
        assert_eq!(client.wait_input_for_test(ticket)?, InputPoll::Complete);
        let owner = endpoint.worker.current()?.id()?;
        assert_eq!(
            *observations
                .lock()
                .map_err(|_| anyhow::anyhow!("observations lock poisoned"))?,
            vec![(owner, JobId(42), Observation::Staged)]
        );
        worker.fail(ticket)?;
        client.close(ticket)?;
        assert_eq!(
            input_commit_status(endpoint, &endpoint.client, ticket, input, offer.ticket)?,
            StatusCode::GONE
        );
        Ok(())
    })
}

#[test]
fn explicit_tree_offer_lost_reply_reclaims_scheduler_and_worker_reservation() -> Result<()> {
    with_native_service(|endpoint, sessions, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let tree = TreeManifest {
            root: bulk_upload_fixture_metadata(),
            entries: BTreeMap::new(),
        };
        let id = endpoint.worker_store.publish_tree(&tree, Vec::new())?;
        *endpoint.tree_offer_fault.lock().unwrap() = TreeOfferFault::LoseNext;
        assert!(client.offer_tree(&tree).is_err());
        let TreeOfferFault::Lost(ticket) = *endpoint.tree_offer_fault.lock().unwrap() else {
            anyhow::bail!("fault did not follow a real ingress reservation");
        };
        assert_eq!(sessions.maintenance_leases()?.tree_offers, 0);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if endpoint.ingress.refresh(ticket).is_err()
                && endpoint.worker_store.evict_tree(id)? != crate::build_runtime::Eviction::Pinned
            {
                break;
            }
            ensure!(
                std::time::Instant::now() < deadline,
                "lost reply orphaned worker ingress or pins"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let next = client.offer_tree(&tree)?;
        assert_ne!(next.ticket, ticket);
        client.commit_tree(next.ticket)?;
        client.close_tree(next.ticket)?;
        assert_eq!(sessions.maintenance_leases()?.tree_offers, 0);
        Ok(())
    })
}

#[test]
fn explicit_tree_offer_failed_encoding_reclaims_real_ingress() -> Result<()> {
    with_native_service(|endpoint, sessions, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let sender = endpoint.client.current()?.id()?;
        let runtime = crate::http_client::io_runtime()?;
        let tree = TreeManifest {
            root: bulk_upload_fixture_metadata(),
            entries: BTreeMap::new(),
        };
        let id = endpoint.worker_store.publish_tree(&tree, Vec::new())?;
        let ticket = runtime
            .block_on(
                client
                    .reservation_control(ReservationControl::OpenTreeOffer, Duration::from_secs(5)),
            )?
            .context("missing explicit reservation")?;
        // Execute the same scheduler response encoder as the HTTP handler,
        // with an output budget too small for even a successful empty offer.
        let error = runtime
            .block_on(offer_tree_response(
                sessions,
                sender,
                ticket,
                tree.clone(),
                1,
            ))
            .expect_err("offer unexpectedly encoded");
        assert!(error.is::<sccache_binary_codec::Error>(), "{error:#}");
        assert_eq!(sessions.maintenance_leases()?.tree_offers, 0);
        assert!(endpoint.ingress.refresh(ticket).is_err());
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while endpoint.worker_store.evict_tree(id)? == crate::build_runtime::Eviction::Pinned {
            ensure!(
                std::time::Instant::now() < deadline,
                "failed encoding orphaned worker pins"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let next = client.offer_tree(&tree)?;
        client.close_tree(next.ticket)?;
        Ok(())
    })
}

#[test]
fn tree_open_replays_lost_reply_and_retires_failed_encoding() -> Result<()> {
    use std::sync::atomic::Ordering;
    with_native_service(|endpoint, sessions, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let worker = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let blob = BlobRef {
            id: ContentId::of(b"input"),
            size: 5,
        };
        let unused = BlobRef {
            id: ContentId::of(b"unused"),
            size: 6,
        };
        let (ticket, id, spec) = admit_lazy_input_fixture(&client, blob, unused)?;
        assert!(matches!(
            client.schedule(ticket, spec)?,
            ScheduleReply::Assigned(_)
        ));
        endpoint.tree_open_fault.store(1, Ordering::Release);
        let read = worker.open_tree(ticket, id)?;
        assert_eq!(read.manifest.id()?, id);
        assert_eq!(
            sessions
                .telemetry()?
                .tickets
                .context("busy telemetry")?
                .tree,
            1
        );
        worker.close_tree_delivery(read.ticket)?;
        endpoint.tree_open_fault.store(2, Ordering::Release);
        assert!(worker.open_tree(ticket, id).is_err());
        assert_eq!(endpoint.tree_open_fault.load(Ordering::Acquire), 0);
        // Guard cleanup uses the same authenticated mesh as real workers.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if sessions
                .telemetry()?
                .tickets
                .is_some_and(|tickets| tickets.tree == 0 && tickets.busy == 0)
            {
                break;
            }
            ensure!(
                std::time::Instant::now() < deadline,
                "failed encoding left a live tree reservation"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let read = worker.open_tree(ticket, id)?;
        assert_eq!(read.manifest.id()?, id);
        client.close(ticket)?;
        assert_eq!(
            sessions
                .telemetry()?
                .tickets
                .context("busy telemetry")?
                .tree,
            0
        );
        Ok(())
    })
}

#[test]
#[cfg(target_os = "linux")]
fn origin_supply_reopens_only_after_observing_replacement_offer() -> Result<()> {
    use crate::build_runtime::wire::{InputDemand, InputPoll};
    use std::time::Instant;
    with_native_service(|endpoint, _, _, _| {
        let client = make_client(endpoint, "client-token")?;
        let worker = make_client(endpoint, "worker-token")?.for_worker(JobId(42));
        let bytes = b"immutable origin payload";
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        let unused = BlobRef {
            id: ContentId::of(b"unused"),
            size: 6,
        };
        let (ticket, tree, spec) = admit_lazy_input_fixture(&client, blob, unused)?;
        assert!(matches!(
            client.schedule(ticket, spec)?,
            ScheduleReply::Assigned(_)
        ));
        let read = worker.open_tree(ticket, tree)?;
        verify_pending_prefetch(endpoint, read.ticket, blob)?;
        let InputPoll::Demand { input, offer } = client.wait_input_for_test(ticket)? else {
            anyhow::bail!("missing initial offer");
        };
        assert_eq!(input, InputDemand { tree, blob });
        let content_tree = NativeStore::blob_retention_manifest(blob)?.id()?;
        // Simulate the worker finishing its ordinary local pin and staging
        // barrier once the origin has committed actual bytes.
        let cancelled = tokio_util::sync::CancellationToken::new();
        let mut opened = 0;
        std::thread::scope(|scope| {
            let finished = scope.spawn(|| -> Result<()> {
                let deadline = Instant::now() + Duration::from_secs(10);
                while !cancelled.is_cancelled() && Instant::now() < deadline {
                    if let Some(pin) = endpoint.worker_store.lookup_tree(content_tree)? {
                        worker.inputs_staged(ticket)?;
                        drop(pin);
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                anyhow::bail!("origin input never reached worker")
            });
            let result = client.supply_test_input(ticket, tree, |demand| {
                assert_eq!(demand, input);
                opened += 1;
                if opened == 1 {
                    // The initial observation is valid, then the worker
                    // loses that reservation before the first source upload.
                    endpoint.ingress.release(offer.ticket)?;
                }
                Ok(Box::new(Cursor::new(bytes)))
            });
            cancelled.cancel();
            let staged = finished
                .join()
                .map_err(|_| anyhow::anyhow!("worker input fixture panicked"))?;
            result?;
            staged
        })?;
        assert_eq!(
            opened, 2,
            "one reopen is needed for the distinct worker reservation"
        );
        let mut actual = Vec::new();
        endpoint
            .worker_store
            .open_available_blob(blob)?
            .context("missing backfilled content")?
            .read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
        worker.close_tree_delivery(read.ticket)?;
        client.close(ticket)?;
        Ok(())
    })
}

fn admit_lazy_input_fixture(
    client: &NativeCacheClient,
    missing: BlobRef,
    unused: BlobRef,
) -> Result<(crate::build_runtime::wire::Ticket, TreeId, ExecutionSpec)> {
    use crate::build_runtime::{TreeEntry, TreePath};
    let metadata = TreeMetadata {
        mode: 0o755,
        modified: TreeTimestamp {
            seconds: 1,
            nanoseconds: 0,
        },
    };
    let root = TreeManifest {
        root: metadata,
        entries: BTreeMap::from([
            (
                TreePath::new(b"missing".to_vec())?,
                TreeEntry::File {
                    blob: missing,
                    metadata,
                },
            ),
            (
                TreePath::new(b"unused".to_vec())?,
                TreeEntry::File {
                    blob: unused,
                    metadata,
                },
            ),
        ]),
    };
    let id = root.id()?;
    let spec = action(&root)?;
    let NativeAdmission::Compile { ticket } = client.admit(
        None,
        &spec,
        ActionMode::Reuse,
        &BTreeMap::from([(id, root)]),
    )?
    else {
        anyhow::bail!("metadata-only admission failed");
    };
    Ok((ticket, id, spec))
}

fn verify_pending_prefetch(
    url: &TestEndpoint,
    ticket: crate::build_runtime::wire::Ticket,
    missing: BlobRef,
) -> Result<()> {
    let transport = url.transport(&url.worker)?;
    let prefetch = InputPrefetchRequest {
        ticket,
        missing: vec![missing],
    };
    crate::http_client::io_runtime()?
        .block_on(
            transport
                .request(http::Method::POST, "/api/v5/native/worker/input_prefetch")?
                .bearer_auth("worker-token")
                .header("Content-Type", "application/octet-stream")
                .header("X-Sccache-Native-Job", "42")
                .body(codec().encode(&prefetch)?)
                .timeout(Duration::from_secs(10))
                .send(),
        )?
        .error_for_status()?;
    let pending = crate::http_client::io_runtime()?.block_on(
        transport
            .request(http::Method::POST, "/api/v5/native/worker/download")?
            .bearer_auth("worker-token")
            .header("Content-Type", "application/octet-stream")
            .header("X-Sccache-Native-Job", "42")
            .body(codec().encode(&(ticket, missing.id))?)
            .timeout(Duration::from_secs(10))
            .send(),
    )?;
    assert!(!pending.status().is_success());
    Ok(())
}

fn publish_replica_fixture(
    worker_store: &NativeStore,
    store: &NativeStore,
    payloads: &[(BlobRef, &[u8]); 2],
) -> Result<()> {
    let output = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([(
            "obj".into(),
            Artifact::File {
                blob: payloads[1].0,
                mode: None,
            },
        )]),
        stdout: Some(payloads[0].0),
        stderr: None,
    };
    publish_fixture_result(worker_store, &output, payloads)?;
    store.publish_tree(
        &NativeStore::blob_retention_manifest(payloads[0].0)?,
        vec![store.stage_expected(payloads[0].0, payloads[0].1)?],
    )?;
    Ok(())
}

// Incompressible data exposes accidental scheduler relay or storage.
fn replica_fixture_output() -> Vec<u8> {
    let mut output = vec![0; 2 * 1024 * 1024];
    blake3::Hasher::new().finalize_xof().fill(&mut output);
    output
}

fn replica_client(
    endpoint: &TestEndpoint,
) -> Result<(crate::build_runtime::PeerId, NativeCacheClient)> {
    let replica = crate::dist::cluster::open_peer(
        endpoint.replica_config.clone(),
        &endpoint.url,
        Role::Node,
        || Ok("replica-token".into()),
    )?;
    let recipient = replica.current()?.id()?;
    let client = NativeCacheClient::new(
        &endpoint.url,
        crate::dist::cluster::PeerTransport::new(replica),
        Duration::from_secs(10),
        1024 * 1024,
    )?;
    Ok((recipient, client))
}

#[test]
fn replica_pull_uses_recipient_grants_and_reuses_resident_content() -> Result<()> {
    use crate::build_runtime::wire::{ReplicaPull, ReplicaReply};
    use crate::dist::native::{PackageTransportTracker, ReplicaReceiver};
    use std::num::NonZeroU64;

    with_native_service(|endpoint, _, network, _| {
        let baseline = (
            endpoint.catalog_file_bytes()?,
            scheduler_body_bytes(network),
        );
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("replica");
        let store = NativeStore::open(&path)?;
        let output = replica_fixture_output();
        let payloads = [b"already resident".as_slice(), output.as_slice()].map(|bytes| {
            (
                BlobRef {
                    id: ContentId::of(bytes),
                    size: bytes.len() as u64,
                },
                bytes,
            )
        });
        publish_replica_fixture(&endpoint.worker_store, &store, &payloads)?;
        let (recipient, client) = replica_client(endpoint)?;
        let producer = endpoint.worker.current()?.id()?;
        let receiver = ReplicaReceiver::new(
            store.clone(),
            client,
            PackageTransportTracker::new(crate::build_runtime::wire::WorkerTiming::default())?,
            NonZeroU64::new(4 * 1024 * 1024).context("replica limit")?,
        );
        let authorizer = super::super::JWTJobAuthorizer::boxed(
            &[7; super::super::JWT_KEY_LENGTH],
            &crate::dist::ServerNonce(1),
        )?;
        let offer = |target| -> Result<ReplicaPull> {
            Ok(ReplicaPull {
                plans: vec![
                    BlobSourcePlan {
                        blob: payloads[0].0,
                        sources: Vec::new(),
                    },
                    BlobSourcePlan {
                        blob: payloads[1].0,
                        sources: vec![BlobSource {
                            peer: producer,
                            routes: endpoint.worker_routes.clone(),
                            token: authorizer
                                .generate_blob_token(payloads[1].0, BlobRecipient::Node(target))?,
                        }],
                    },
                ],
                max_cost: Duration::from_secs(10),
            })
        };
        // A publication acknowledgement means durable content, not that
        // every asynchronous drain task has dropped its store ownership.
        // Reopening models process shutdown, so use a dedicated runtime
        // and join its blocking tasks before reacquiring the root lock.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        assert_eq!(
            runtime.block_on(receiver.pull(offer(producer)?))?,
            ReplicaReply::Unavailable
        );
        assert!(store.open_available_physical(payloads[1].0)?.is_none());
        let mut cheap = offer(recipient)?;
        cheap.max_cost = Duration::from_nanos(1);
        assert_ne!(
            runtime.block_on(receiver.pull(cheap))?,
            ReplicaReply::Retained
        );
        let valid = offer(recipient)?;
        assert_eq!(
            runtime.block_on(receiver.pull(valid.clone()))?,
            ReplicaReply::Retained
        );
        let root = replica_fixture_root(&payloads)?;
        assert!(store.lookup_tree(root)?.is_some());
        // Replay succeeds without any source, and does not invent an action.
        let mut replay = valid;
        for plan in &mut replay.plans {
            plan.sources.clear();
        }
        assert_eq!(
            runtime.block_on(receiver.pull(replay))?,
            ReplicaReply::Retained
        );
        assert_eq!(store.stats()?.actions, 0);
        assert_eq!(store.stats()?.blobs, 2);
        drop(receiver);
        drop(store);
        drop(runtime);
        verify_reopened_replica(endpoint, network, &path, root, &payloads, baseline)
    })
}

fn replica_fixture_root(payloads: &[(BlobRef, &[u8])]) -> Result<crate::build_runtime::TreeId> {
    let closure = payloads
        .iter()
        .map(|(blob, _)| (blob.id, blob.size))
        .collect();
    NativeStore::replica_retention_manifest(&closure)?.id()
}

fn verify_reopened_replica(
    endpoint: &TestEndpoint,
    network: &NetworkMeter,
    path: &std::path::Path,
    root: crate::build_runtime::TreeId,
    payloads: &[(BlobRef, &[u8]); 2],
    baseline: (u64, u64),
) -> Result<()> {
    let reopened = NativeStore::open(path)?;
    assert!(reopened.lookup_tree(root)?.is_some());
    assert_eq!(reopened.stats()?.blobs, 2);
    for &(reference, expected) in payloads {
        let mut actual = Vec::new();
        reopened
            .open_available_blob(reference)?
            .context("replica content missing after reopen")?
            .read_to_end(&mut actual)?;
        assert_eq!(actual, expected);
    }
    assert_eq!(reopened.stats()?.actions, 0);
    assert!(endpoint.catalog_file_bytes()?.saturating_sub(baseline.0) < payloads[1].0.size / 4);
    assert!(scheduler_body_bytes(network).saturating_sub(baseline.1) < payloads[1].0.size / 4);
    Ok(())
}
