use super::*;
use crate::ActionMode;
use crate::{
    ActionFingerprint, Artifact, BlobEncoding, ContentId, Eviction, ExecutionRoot, PackageIdentity,
    TreeMetadata, TreeRecipe, TreeTimestamp,
};
use std::{
    collections::BTreeMap,
    io::{Read, Seek, SeekFrom},
};

#[test]
fn oversized_manifest_is_shared_while_live_without_idle_cache_ownership() -> Result<()> {
    let manifest = empty_root();
    let id = manifest.id()?;
    let input = InputManifest::new(manifest)?;
    let mut catalog = ManifestCatalog::default();
    catalog.remember(id, Arc::clone(&input), 2, 1);
    let held = catalog.get(id).context("live manifest not shared")?;
    assert_eq!(held.manifest(), input.manifest());
    assert_eq!(held.blobs(), input.blobs());
    drop(input);
    assert_eq!(catalog.get(id).context("second live owner lost")?.id(), id);
    drop(held);
    assert!(catalog.get(id).is_none());
    Ok(())
}

#[tokio::test]
async fn cancelled_async_commit_finishes_session_and_can_be_replayed() -> Result<()> {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    let temp = tempfile::tempdir()?;
    let service = Arc::new(service(temp.path())?);
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let NativeAdmission::Compile { ticket } =
        service.admit(None, request()?, worker, ActionMode::Reuse, BTreeMap::new())?
    else {
        bail!("expected compilation")
    };
    let output = manifest(b"object");
    let blob = output.outputs["obj"].test_file_blob();
    service.begin(ticket, worker, output.clone())?;
    service.publish_worker(ticket, &output, &[(blob, b"object")])?;
    let mut commit = Box::pin(service.sessions.commit_async(ticket, worker));
    poll_fn(|cx| {
        assert!(commit.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(commit);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if service.status(ticket)? == NativeStatus::Ready(output.clone()) {
                return Ok::<(), anyhow::Error>(());
            }
            tokio::task::yield_now().await;
        }
    })
    .await??;
    assert_eq!(service.sessions.commit_async(ticket, worker).await?, output);
    drop(service);
    Ok(())
}

// Production sessions use a real metadata catalog and a separate worker
// CAS. The in-process transport exercises the same exact owner protocol as
// the authenticated HTTP transport; no scheduler-side result upload shim.
struct TestWorker {
    peer: crate::PeerId,
    leases: crate::OwnerLeases,
    ingress: Arc<crate::TreeIngress>,
    store: NativeStore,
    other_workers: Mutex<BTreeMap<crate::PeerId, Arc<crate::TreeIngress>>>,
    stalled_retirement: Mutex<Option<crate::PeerId>>,
    result_acquisitions: std::sync::atomic::AtomicUsize,
    paused_owner: Mutex<Option<Arc<OwnerAcquirePause>>>,
    paused_input_offer: Mutex<Option<Arc<InputOfferPause>>>,
}

#[derive(Default)]
struct OwnerAcquirePause {
    acquired: tokio::sync::Notify,
    released: tokio::sync::Notify,
    group: Mutex<Option<Ticket>>,
}

#[derive(Default)]
struct InputOfferPause {
    offered: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

impl crate::OwnerLeaseTransport for TestWorker {
    fn live_workers(&self) -> Result<Vec<crate::PeerId>> {
        Ok(vec![self.peer])
    }
    fn request(
        &self,
        worker: crate::PeerId,
        request: crate::wire::OwnerLeaseRequest,
    ) -> crate::OwnerLeaseFuture<'_> {
        Box::pin(async move {
            use crate::wire::{OwnerLeaseReply, OwnerLeaseRequest};
            ensure!(worker == self.peer, "unknown test worker");
            if matches!(
                &request,
                crate::wire::OwnerLeaseRequest::Acquire {
                    object: crate::wire::OwnerObject::Result { .. },
                    ..
                }
            ) {
                self.result_acquisitions
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let pause = self.paused_owner.lock().unwrap().clone();
            let acquire = match &request {
                OwnerLeaseRequest::Acquire {
                    group,
                    create: true,
                    ..
                } => Some(*group),
                _ => None,
            };
            let release = match &request {
                OwnerLeaseRequest::Release { group } => Some(*group),
                _ => None,
            };
            let reply = self.leases.handle(request)?;
            if let Some(pause) = pause {
                if let Some(group) = acquire
                    && matches!(reply, OwnerLeaseReply::Acquired(_))
                {
                    *pause.group.lock().unwrap() = Some(group);
                    pause.acquired.notify_one();
                    // The real CAS group is live, but its response is lost.
                    std::future::pending::<()>().await;
                }
                if release.is_some() && release == *pause.group.lock().unwrap() {
                    pause.released.notify_one();
                }
            }
            Ok(reply)
        })
    }
}

impl crate::TreeIngressTransport for TestWorker {
    fn workers(&self) -> Result<BTreeMap<crate::PeerId, sccache_peer_identity::RouteSet>> {
        let routes = sccache_peer_identity::RouteSet::new("127.0.0.1:12345".parse()?, []);
        let others = self
            .other_workers
            .lock()
            .map_err(|_| anyhow!("test routes poisoned"))?;
        let mut workers = BTreeMap::from([(self.peer, routes.clone())]);
        workers.extend(others.keys().map(|&peer| (peer, routes.clone())));
        drop(others);
        Ok(workers)
    }
    fn package_catalog(
        &self,
        worker: crate::PeerId,
        query: Arc<crate::PackageCatalogQuery>,
    ) -> crate::PackageCatalogFuture<'_> {
        Box::pin(async move {
            ensure!(worker == self.peer, "unknown worker");
            self.store.package_catalog(query.blobs())
        })
    }

    fn ingress(
        &self,
        worker: crate::PeerId,
        request: crate::wire::TreeIngressRequest,
    ) -> crate::TreeIngressFuture<'_> {
        Box::pin(async move {
            let stalled = *self
                .stalled_retirement
                .lock()
                .map_err(|_| anyhow!("test routes poisoned"))?
                == Some(worker);
            if stalled
                && matches!(
                    &request,
                    crate::wire::TreeIngressRequest::IncrementalRetire { .. }
                )
            {
                std::future::pending::<()>().await;
            }
            let ingress = if worker == self.peer {
                Arc::clone(&self.ingress)
            } else {
                self.other_workers
                    .lock()
                    .map_err(|_| anyhow!("test routes poisoned"))?
                    .get(&worker)
                    .cloned()
                    .context("unknown test worker")?
            };
            let pause = if matches!(&request, crate::wire::TreeIngressRequest::Offer { .. }) {
                self.paused_input_offer
                    .lock()
                    .map_err(|_| anyhow!("test routes poisoned"))?
                    .take()
            } else {
                None
            };
            let reply = ingress.handle(request).await?;
            if let Some(pause) = pause {
                pause.offered.notify_one();
                pause.resume.notified().await;
            }
            Ok(reply)
        })
    }
}

struct TestService {
    sessions: Arc<NativeSessions>,
    worker: NativeStore,
    transport: Arc<TestWorker>,
    ingress: Arc<crate::TreeIngress>,
    _directory: tempfile::TempDir,
}

impl TestService {
    #[cfg(target_os = "linux")]
    fn into_restart_transport(self) -> (Arc<TestWorker>, tempfile::TempDir) {
        let Self {
            sessions,
            transport,
            worker,
            ingress,
            _directory: worker_directory,
        } = self;
        drop(sessions);
        drop(worker);
        drop(ingress);
        (transport, worker_directory)
    }
}

impl std::ops::Deref for TestService {
    type Target = Arc<NativeSessions>;
    fn deref(&self) -> &Self::Target {
        &self.sessions
    }
}

fn run<F: Future + Send>(future: F) -> F::Output
where
    F::Output: Send,
{
    static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    let runtime = RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    });
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|scope| scope.spawn(|| runtime.block_on(future)).join().unwrap())
    } else {
        runtime.block_on(future)
    }
}

impl TestService {
    fn poll_initial_input(&self, ticket: Ticket, sender: crate::PeerId) -> Result<InputPoll> {
        run(self.sessions.poll_input(InputWatch::new(ticket), sender))
    }

    fn open_tree(&self, id: TreeId, reader: Publisher, action: Ticket) -> Result<TreeRead> {
        let ticket =
            self.reserve_tree_delivery(action, reader, TreeDeliveryTarget::Required(id))?;
        let result = self.sessions.open_tree(ticket, reader);
        if result.is_err() {
            self.close_tree_delivery(ticket, reader)?;
        }
        result
    }

    async fn open_incremental(
        &self,
        action: Ticket,
        reader: Publisher,
    ) -> Result<Option<TreeRead>> {
        let ticket =
            match self.reserve_tree_delivery(action, reader, TreeDeliveryTarget::Incremental) {
                Ok(ticket) => ticket,
                Err(error) if error.is::<NativeServiceBusy>() => return Ok(None),
                Err(error) => return Err(error),
            };
        let result = self.sessions.open_incremental(ticket, reader).await;
        if !matches!(result, Ok(Some(_))) {
            self.close_tree_delivery(ticket, reader)?;
        }
        result
    }

    fn admit(
        &self,
        trace: Option<crate::wire::TraceContext>,
        request: ActionRequest,
        publisher: Publisher,
        mode: ActionMode,
        declared: BTreeMap<TreeId, TreeManifest>,
    ) -> Result<NativeAdmission> {
        self.admit_as(test_peer(3), trace, request, publisher, mode, declared)
    }

    fn admit_as(
        &self,
        owner: crate::PeerId,
        trace: Option<crate::wire::TraceContext>,
        request: ActionRequest,
        publisher: Publisher,
        mode: ActionMode,
        declared: BTreeMap<TreeId, TreeManifest>,
    ) -> Result<NativeAdmission> {
        let ticket = self.sessions.open_admission(owner)?;
        let result = run(self
            .sessions
            .admit(ticket, owner, trace, request, mode.into(), declared))
        .map(AdmissionDecision::into_reply);
        if matches!(
            &result,
            Ok(NativeAdmission::Hit { .. } | NativeAdmission::Compile { .. })
        ) {
            // In-process fixture directly assigns the simulated worker.
            NativeSessions::lock(&self.sessions.get(ticket)?)?.publisher = publisher;
        } else {
            self.sessions.cancel_admission(ticket, owner)?;
        }
        result
    }
    fn commit(&self, ticket: Ticket, publisher: Publisher) -> Result<ResultManifest> {
        run(self.sessions.commit_async(ticket, publisher))
    }
    fn retain_result(
        &self,
        group: Ticket,
        action: Ticket,
        result: crate::ResultId,
        owner: crate::PeerId,
    ) -> Result<()> {
        run(self.sessions.retain_result(group, action, result, owner))
    }
    fn publish_worker(
        &self,
        ticket: Ticket,
        manifest: &ResultManifest,
        parts: &[(BlobRef, &[u8])],
    ) -> Result<()> {
        let session = self.get(ticket)?;
        let fingerprint = {
            let state = NativeSessions::lock(&session)?;
            let Phase::Pending(pending) = &state.phase else {
                bail!("test action no longer pending")
            };
            let action = &**pending;
            let fingerprint = action.request.action_fingerprint()?;
            drop(state);
            fingerprint
        };
        let staged = parts
            .iter()
            .map(|(blob, bytes)| self.worker.stage_expected(*blob, *bytes))
            .collect::<Result<Vec<_>>>()?;
        self.worker
            .publish(&fingerprint, manifest, staged, ActionMode::Refresh)?;
        Ok(())
    }
}

fn test_package_policy() -> Result<crate::PackagePolicy> {
    crate::PackagePolicy::normalized_archive(100, 100_000, 100_000, 100_000)
}

fn service(dir: &std::path::Path) -> Result<TestService> {
    service_with_owner_budget(dir, 1024 * 1024)
}

fn service_with_owner_budget(dir: &std::path::Path, budget: usize) -> Result<TestService> {
    service_with_limits(dir, budget, test_session_limits())
}

fn service_with_limits(
    dir: &std::path::Path,
    budget: usize,
    limits: SessionLimits,
) -> Result<TestService> {
    let catalog_directory = dir.join("catalog");
    let directory = tempfile::tempdir()?;
    let worker = NativeStore::open(&directory.path().join("worker"))?;
    let ingress = ingress_service(worker.clone())?;
    let transport = Arc::new(TestWorker {
        peer: test_peer(1),
        leases: crate::OwnerLeases::new(worker.clone(), Duration::from_secs(60), budget)?
            .with_package_policy(Some(test_package_policy()?)),
        ingress: Arc::clone(&ingress),
        store: worker.clone(),
        other_workers: Mutex::default(),
        stalled_retirement: Mutex::default(),
        result_acquisitions: std::sync::atomic::AtomicUsize::default(),
        paused_owner: Mutex::default(),
        paused_input_offer: Mutex::default(),
    });
    let sessions = test_sessions_with_limits(&catalog_directory, &transport, limits)?;
    Ok(TestService {
        sessions,
        worker,
        transport,
        ingress,
        _directory: directory,
    })
}

fn test_session_limits() -> SessionLimits {
    SessionLimits {
        idle_timeout: Duration::from_secs(10),
        max_sessions: 8,
        max_result_bytes: 1024,
        max_result_blobs: 8,
        max_tree_bytes: 1024 * 1024,
        max_tree_blobs: 100,
        max_manifest_cache_bytes: 1024 * 1024,
        peer_discovery_timeout: Duration::from_secs(1),
    }
}

#[cfg(target_os = "linux")]
fn test_sessions(
    catalog_directory: &std::path::Path,
    transport: &Arc<TestWorker>,
) -> Result<Arc<NativeSessions>> {
    test_sessions_with_limits(catalog_directory, transport, test_session_limits())
}

fn test_sessions_with_limits(
    catalog_directory: &std::path::Path,
    transport: &Arc<TestWorker>,
    limits: SessionLimits,
) -> Result<Arc<NativeSessions>> {
    let results = OwnerResults::new(
        crate::ResultCatalog::open(catalog_directory, 11, 1024 * 1024)?,
        transport.clone(),
        Duration::ZERO,
        2,
    )?;
    let sessions = Arc::new(NativeSessions::new(results, transport.clone(), limits)?);
    sessions.input_manifest(empty_root().id()?, Some(empty_root()))?;
    Ok(sessions)
}

fn ingress_service(store: NativeStore) -> Result<Arc<crate::TreeIngress>> {
    Ok(Arc::new(crate::TreeIngress::new(
        store,
        crate::TreeIngressLimits {
            idle_timeout: Duration::from_secs(10),
            metadata_bytes: 1024 * 1024,
            concurrent_uploads: 4,
            uploads_per_tree: 2,
        },
    )?))
}

fn upload_encoded(
    service: &crate::TreeIngress,
    ticket: Ticket,
    sender: crate::PeerId,
    declared: BlobRef,
    contents: &[u8],
) -> Result<()> {
    let mut encoded = tempfile::tempfile()?;
    crate::encode_native_blob(contents, &mut encoded, None)?;
    encoded.seek(SeekFrom::Start(0))?;
    let (claim, mut stage) =
        service.prepare_upload(ticket, sender, declared, BlobEncoding::ZstdChunks)?;
    stage.read_from(encoded)?;
    claim.finish(stage.finish()?)
}

fn decoded_download(
    service: &TestService,
    ticket: Ticket,
    publisher: Publisher,
    id: ContentId,
) -> Result<crate::BlobReader> {
    let session = service.get(ticket)?;
    let result_blob = {
        let state = NativeSessions::lock(&session)?;
        let blob = if state.kind == Kind::Action {
            let blobs = match &state.phase {
                Phase::Ready(Ready::Result(lease)) => lease.blobs(),
                _ => state
                    .negotiated_result()
                    .context("missing result preview")?
                    .blobs(),
            };
            Some(BlobRef {
                id,
                size: *blobs.get(&id).context("undeclared blob")?,
            })
        } else {
            None
        };
        drop(state);
        blob
    };
    if let Some(blob) = result_blob {
        assert_eq!(
            service.authorize_blob_sources(ticket, publisher, &[blob])?,
            vec![Some(test_peer(1))]
        );
        let (file, encoding) = service
            .worker
            .open_available_physical(blob)?
            .context("missing worker blob")?;
        crate::BlobReader::open(file, encoding)
    } else {
        bail!("test download requires a result")
    }
}

fn input_tree(parts: &[(&str, &[u8])]) -> Result<TreeManifest> {
    let mut tree = empty_root();
    for &(name, bytes) in parts {
        tree.entries.insert(
            crate::TreePath::new(name.as_bytes().to_vec())?,
            crate::TreeEntry::File {
                blob: BlobRef {
                    id: ContentId::of(bytes),
                    size: bytes.len() as u64,
                },
                metadata: TreeMetadata {
                    mode: 0o644,
                    modified: tree.root.modified,
                },
            },
        );
    }
    Ok(tree)
}

fn empty_root() -> TreeManifest {
    TreeManifest {
        root: TreeMetadata {
            mode: 0o755,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        },
        entries: BTreeMap::new(),
    }
}

fn selection() -> DeliverySelection {
    DeliverySelection {
        profile: ContentId::of(b"test command family"),
        outputs: BTreeSet::from(["obj".into()]),
    }
}

fn request() -> Result<ActionRequest> {
    let root = empty_root();
    let id = root.id()?;
    Ok(ActionRequest {
        late_link: None,
        runtime_dependencies: crate::wire::RuntimeDependencies::Static,
        incremental: None,
        working_producer: None,
        early_outputs: BTreeSet::new(),
        result_fingerprint: None,
        fingerprint: ActionFingerprint {
            schema: "test-native-v1".into(),
            components: BTreeMap::from([("source".into(), ContentId::of(b"input"))]),
        },
        root: ExecutionRoot {
            id,
            recipe: TreeRecipe::union(root.root, [id]),
        },
        input_trees: BTreeSet::from([id]),
        required_outputs: BTreeMap::from([("obj".into(), crate::OutputKind::File)]),
        optional_outputs: BTreeMap::new(),
    })
}

fn manifest(bytes: &[u8]) -> ResultManifest {
    ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([(
            "obj".into(),
            Artifact::File {
                blob: BlobRef {
                    id: ContentId::of(bytes),
                    size: bytes.len() as u64,
                },
                mode: Some(0o644),
            },
        )]),
        stdout: None,
        stderr: None,
    }
}

fn publish_recompute_fixture(
    service: &TestService,
    request: &ActionRequest,
    declared: BTreeMap<TreeId, TreeManifest>,
    mode: ActionMode,
    bytes: &[u8],
) -> Result<ResultManifest> {
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let NativeAdmission::Compile { ticket } =
        service.admit(None, request.clone(), worker, mode, declared)?
    else {
        bail!("expected compilation")
    };
    let result = manifest(bytes);
    let blob = result.outputs["obj"].test_file_blob();
    service.begin(ticket, worker, result.clone())?;
    service.publish_worker(ticket, &result, &[(blob, bytes)])?;
    assert_eq!(service.commit(ticket, worker)?, result);
    service.close(ticket, Publisher::Client)?;
    Ok(result)
}

fn recompute_hit(service: &TestService, request: &ActionRequest) -> Result<Ticket> {
    let NativeAdmission::Hit { ticket, .. } = service.admit(
        None,
        request.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected live hit")
    };
    Ok(ticket)
}

async fn accepted_quote(
    service: &TestService,
    hit: Ticket,
    request: &ActionRequest,
    result: &ResultManifest,
    declared: BTreeMap<TreeId, TreeManifest>,
) -> Result<crate::wire::RecomputeReserveRequest> {
    let selection = selection();
    let missing = result.selected_blobs(&selection.outputs)?;
    let RecomputePreparation::Ready(prepared) = service
        .prepare_recompute_quote(
            hit,
            test_peer(3),
            request.clone(),
            selection,
            missing,
            declared,
        )
        .await?
    else {
        bail!("expected verified quote preparation")
    };
    let quote = RecomputeQuote {
        witness: prepared.witness,
        worker: test_peer(2),
        completion: Duration::from_millis(100),
        cost: Duration::from_millis(200),
    };
    let token = service.retain_recompute_quote(prepared, quote)?;
    Ok(crate::wire::RecomputeReserveRequest {
        hit,
        token,
        quote,
        max_cost: Duration::from_secs(5),
        trace: None,
    })
}

fn large_recompute_inputs(files: u32) -> Result<(ActionRequest, BTreeMap<TreeId, TreeManifest>)> {
    let mut root = empty_root();
    for index in 0..files {
        root.entries.insert(
            crate::TreePath::new(format!("compiler-header-{index:05}.h").into_bytes())?,
            crate::TreeEntry::File {
                blob: BlobRef {
                    id: ContentId::of(&index.to_le_bytes()),
                    size: 4096,
                },
                metadata: TreeMetadata {
                    mode: 0o644,
                    modified: root.root.modified,
                },
            },
        );
    }
    let id = root.id()?;
    let mut request = request()?;
    request.root = ExecutionRoot {
        id,
        recipe: TreeRecipe::union(root.root, [id]),
    };
    request.input_trees = BTreeSet::from([id]);
    let declared = BTreeMap::from([(id, root)]);
    Ok((request, declared))
}

#[tokio::test]
async fn large_recompute_quote_transfers_verified_preparation_to_assignment() -> Result<()> {
    use crate::wire::RecomputeReserveReply;
    use std::sync::atomic::Ordering::Relaxed;
    const FILES: u32 = 8192;
    let dir = tempfile::tempdir()?;
    let service = service_with_limits(
        dir.path(),
        1024 * 1024,
        SessionLimits {
            max_tree_blobs: FILES as usize,
            max_tree_bytes: 64 * 1024 * 1024,
            max_manifest_cache_bytes: 1,
            ..test_session_limits()
        },
    )?;
    let (request, declared) = large_recompute_inputs(FILES)?;
    let id = request.root.id;
    let result = publish_recompute_fixture(
        &service,
        &request,
        declared.clone(),
        ActionMode::Reuse,
        b"object",
    )?;
    let hit = recompute_hit(&service, &request)?;
    let counts = &service.preparation_counts;
    let snapshot = || {
        [
            counts.root_compositions.load(Relaxed),
            counts.root_identities.load(Relaxed),
            counts.placement_closures.load(Relaxed),
        ]
    };
    let before = snapshot();
    let selection = selection();
    let missing = result.selected_blobs(&selection.outputs)?;
    assert!(matches!(
        service.prepare_recompute_quote(hit, test_peer(3), request.clone(), selection.clone(), missing, BTreeMap::new()).await?,
        RecomputePreparation::MissingInputs { trees } if trees == BTreeSet::from([id])
    ));
    assert_eq!(snapshot(), before);
    let manifest_bytes = sccache_binary_codec::encoding().encoded_size(&declared)?;
    let expected_blobs = declared[&id].identity_and_blobs()?.1;
    let reservation = accepted_quote(&service, hit, &request, &result, declared).await?;
    let quoted = {
        let session = service.get(hit)?;
        let state = NativeSessions::lock(&session)?;
        Arc::clone(
            &state
                .recompute_quote
                .as_ref()
                .context("missing quote")?
                .prepared
                .placement,
        )
    };
    let expected_counts = [before[0] + 1, before[1] + 1, before[2] + 1];
    assert_eq!(snapshot(), expected_counts);
    let child = service.open_admission(test_peer(3))?;
    let reservation_bytes =
        sccache_binary_codec::encoding().encoded_size(&(child, &reservation))?;
    assert!(manifest_bytes > 512 * 1024);
    assert!(reservation_bytes < 1024);
    assert_eq!(
        service
            .reserve_recompute(child, reservation.clone(), test_peer(3))
            .await?,
        RecomputeReserveReply::Reserved(child)
    );
    assert_eq!(snapshot(), expected_counts);
    assert_eq!(
        service
            .reserve_recompute(child, reservation, test_peer(3))
            .await?,
        RecomputeReserveReply::Reserved(child)
    );
    eprintln!(
        "recompute: {FILES} input files; {manifest_bytes} manifest bytes eliminated from reservation; {reservation_bytes} total reservation bytes; one root composition, one root identity, one placement closure"
    );
    verify_recompute_assignment(
        &service,
        &request,
        child,
        &quoted,
        &expected_blobs,
        expected_counts,
    )?;
    service.close(child, Publisher::Client)?;
    drop(quoted);
    // Only the active quote or child may retain this over-budget manifest.
    assert!(service.input_manifest(id, None)?.is_none());
    assert_eq!(service.status(hit)?, NativeStatus::Ready(result));
    service.close(hit, Publisher::Client)?;
    drop(service);
    Ok(())
}

fn verify_recompute_assignment(
    service: &TestService,
    request: &ActionRequest,
    child: Ticket,
    quoted: &Arc<PlacementInputs>,
    expected_blobs: &BTreeMap<ContentId, u64>,
    expected_counts: [usize; 3],
) -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let selection = selection();
    let counts = &service.preparation_counts;
    let snapshot = || {
        [
            counts.root_compositions.load(Relaxed),
            counts.root_identities.load(Relaxed),
            counts.placement_closures.load(Relaxed),
        ]
    };
    let mut changed_request = request.clone();
    changed_request
        .fingerprint
        .components
        .insert("changed".into(), ContentId::of(b"changed"));
    assert!(
        service
            .prepare_schedule(child, &changed_request, test_peer(3), selection.clone())
            .is_err()
    );
    let changed_selection = DeliverySelection {
        profile: ContentId::of(b"changed outputs"),
        outputs: BTreeSet::new(),
    };
    assert!(
        service
            .prepare_schedule(child, request, test_peer(3), changed_selection)
            .is_err()
    );
    let SchedulePreparation::Dispatch(dispatch) =
        service.prepare_schedule(child, request, test_peer(3), selection.clone())?
    else {
        bail!("expected assignment")
    };
    assert_eq!(
        dispatch
            .recompute_constraint()
            .context("missing recomputation constraint")?
            .worker,
        test_peer(2)
    );
    let placement = dispatch.placement_inputs();
    assert!(Arc::ptr_eq(quoted, placement));
    assert_eq!(
        placement.totals(),
        (
            expected_blobs.values().sum::<u64>(),
            expected_blobs.len() as u64
        )
    );
    assert_eq!(placement.trees.len(), 1);
    assert_eq!(placement.trees[0].as_ref(), expected_blobs);
    assert_eq!(snapshot(), expected_counts);
    let refusal = ScheduleReply::Unavailable {
        message: "dynamic reprice refused".into(),
    };
    assert_eq!(dispatch.finish(refusal.clone())?, refusal);
    for _ in 0..3 {
        let SchedulePreparation::Dispatch(retry) =
            service.prepare_schedule(child, request, test_peer(3), selection.clone())?
        else {
            bail!("expected retry");
        };
        assert!(Arc::ptr_eq(quoted, retry.placement_inputs()));
        assert_eq!(snapshot(), expected_counts);
        assert_eq!(counts.placement_entries.load(Relaxed), 0);
        drop(retry);
    }
    let assigned = ScheduleReply::Assigned(WorkerAllocation {
        peer: test_peer(2),
        worker_name: None,
        routes: sccache_peer_identity::RouteSet::new("127.0.0.1:10501".parse()?, []),
        job: 42,
        auth: "recompute proof".into(),
    });
    let SchedulePreparation::Dispatch(retry) =
        service.prepare_schedule(child, request, test_peer(3), selection.clone())?
    else {
        bail!("expected successful retry");
    };
    assert!(Arc::ptr_eq(quoted, retry.placement_inputs()));
    assert_eq!(retry.finish(assigned.clone())?, assigned);
    assert_eq!(Arc::strong_count(quoted), 1);
    assert!(matches!(
        service.prepare_schedule(child, request, test_peer(3), selection)?,
        SchedulePreparation::Replay(reply) if reply == assigned
    ));
    assert_eq!(snapshot(), expected_counts);
    Ok(())
}

#[tokio::test]
async fn recompute_quotes_are_single_use_owned_and_generation_conditional() -> Result<()> {
    use crate::wire::RecomputeReserveReply;
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let request = request()?;
    let result = publish_recompute_fixture(
        &service,
        &request,
        BTreeMap::new(),
        ActionMode::Reuse,
        b"object",
    )?;
    let hit = recompute_hit(&service, &request)?;
    let other_hit = recompute_hit(&service, &request)?;
    let original = accepted_quote(&service, hit, &request, &result, BTreeMap::new()).await?;
    let reservation = accepted_quote(&service, hit, &request, &result, BTreeMap::new()).await?;
    let child = service.open_admission(test_peer(3))?;
    assert_eq!(
        service
            .reserve_recompute(child, original, test_peer(3))
            .await?,
        RecomputeReserveReply::Unavailable
    );
    let other_child = service.open_admission(test_peer(4))?;
    assert_eq!(
        service
            .reserve_recompute(other_child, reservation.clone(), test_peer(4))
            .await
            .unwrap_err()
            .downcast_ref::<NativeLeaseRejected>(),
        Some(&NativeLeaseRejected::Unauthorized)
    );
    service.cancel_admission(other_child, test_peer(4))?;
    let mut changed = reservation.clone();
    changed.hit = other_hit;
    assert_eq!(
        service
            .reserve_recompute(child, changed, test_peer(3))
            .await?,
        RecomputeReserveReply::Unavailable
    );
    let mut changed = reservation.clone();
    changed.quote.worker = test_peer(5);
    assert_eq!(
        service
            .reserve_recompute(child, changed, test_peer(3))
            .await?,
        RecomputeReserveReply::Unavailable
    );
    let mut changed = reservation.clone();
    changed.max_cost = changed.quote.cost;
    assert_eq!(
        service
            .reserve_recompute(child, changed, test_peer(3))
            .await?,
        RecomputeReserveReply::Unavailable
    );
    let competitor = service.open_admission(test_peer(3))?;
    let (left, right) = tokio::join!(
        service.reserve_recompute(child, reservation.clone(), test_peer(3)),
        service.reserve_recompute(competitor, reservation.clone(), test_peer(3)),
    );
    let (child, competitor) = match (left?, right?) {
        (RecomputeReserveReply::Reserved(winner), RecomputeReserveReply::Unavailable)
            if winner == child =>
        {
            (child, competitor)
        }
        (RecomputeReserveReply::Unavailable, RecomputeReserveReply::Reserved(winner))
            if winner == competitor =>
        {
            (competitor, child)
        }
        replies => bail!("expected exactly one reservation, got {replies:?}"),
    };
    let competing_quote =
        accepted_quote(&service, other_hit, &request, &result, BTreeMap::new()).await?;
    assert_eq!(
        service
            .reserve_recompute(competitor, competing_quote, test_peer(3))
            .await?,
        RecomputeReserveReply::Unavailable
    );
    service.cancel_admission(child, test_peer(3))?;
    assert_eq!(
        service
            .reserve_recompute(competitor, reservation, test_peer(3))
            .await?,
        RecomputeReserveReply::Unavailable
    );
    verify_recompute_expiry_and_generation(&service, &request, result, hit, other_hit, competitor)
        .await?;
    drop(service);
    Ok(())
}

async fn verify_recompute_expiry_and_generation(
    service: &TestService,
    request: &ActionRequest,
    result: ResultManifest,
    hit: Ticket,
    other_hit: Ticket,
    competitor: Ticket,
) -> Result<()> {
    use crate::wire::RecomputeReserveReply;
    let expired = accepted_quote(service, hit, request, &result, BTreeMap::new()).await?;
    {
        let session = service.get(hit)?;
        NativeSessions::lock(&session)?
            .recompute_quote
            .as_mut()
            .context("missing quote")?
            .expires = Instant::now();
    }
    assert_eq!(
        service
            .reserve_recompute(competitor, expired, test_peer(3))
            .await?,
        RecomputeReserveReply::Unavailable
    );
    service.reap()?;
    assert_eq!(service.status(hit)?, NativeStatus::Ready(result.clone()));
    let stale = accepted_quote(service, hit, request, &result, BTreeMap::new()).await?;
    let replacement = publish_recompute_fixture(
        service,
        request,
        BTreeMap::new(),
        ActionMode::Refresh,
        b"replacement",
    )?;
    assert_eq!(
        service
            .reserve_recompute(competitor, stale, test_peer(3))
            .await?,
        RecomputeReserveReply::Unavailable
    );
    assert_eq!(service.status(hit)?, NativeStatus::Ready(result));
    let fresh_hit = recompute_hit(service, request)?;
    let fresh = accepted_quote(service, fresh_hit, request, &replacement, BTreeMap::new()).await?;
    assert_eq!(
        service
            .reserve_recompute(competitor, fresh.clone(), test_peer(3))
            .await?,
        RecomputeReserveReply::Reserved(competitor)
    );
    service.close(fresh_hit, Publisher::Client)?;
    // A published child owns its own preparation. Losing the original
    // delivery ticket must not invalidate an exact reservation replay.
    assert_eq!(
        service
            .reserve_recompute(competitor, fresh, test_peer(3))
            .await?,
        RecomputeReserveReply::Reserved(competitor)
    );
    service.cancel_admission(competitor, test_peer(3))?;
    let fresh_hit = recompute_hit(service, request)?;
    let closing =
        accepted_quote(service, fresh_hit, request, &replacement, BTreeMap::new()).await?;
    service.close(fresh_hit, Publisher::Client)?;
    let child = service.open_admission(test_peer(3))?;
    assert_eq!(
        service
            .reserve_recompute(child, closing, test_peer(3))
            .await
            .unwrap_err()
            .downcast_ref::<NativeLeaseRejected>(),
        Some(&NativeLeaseRejected::Expired)
    );
    service.cancel_admission(child, test_peer(3))?;
    service.close(hit, Publisher::Client)?;
    service.close(other_hit, Publisher::Client)?;
    Ok(())
}

#[test]
fn concurrent_result_declaration_is_metadata_only_and_rejects_changes() -> Result<()> {
    use std::{sync::Barrier, thread};
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let NativeAdmission::Compile { ticket } =
        service.admit(None, request()?, worker, ActionMode::Reuse, BTreeMap::new())?
    else {
        bail!("expected compilation")
    };
    let output = manifest(b"object");
    let barrier = Barrier::new(8);
    thread::scope(|scope| -> Result<()> {
        let jobs = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    service.begin(ticket, worker, output.clone())
                })
            })
            .collect::<Vec<_>>();
        for job in jobs {
            job.join()
                .map_err(|_| anyhow!("declaration thread panicked"))??;
        }
        Ok(())
    })?;
    assert!(
        service
            .begin(ticket, worker, manifest(b"different"))
            .is_err()
    );
    let blob = output.outputs["obj"].test_file_blob();
    assert!(
        service
            .ingress
            .prepare_upload(ticket, test_peer(1), blob, BlobEncoding::Raw)
            .is_err()
    );
    // A worker declaration alone is never sufficient to publish a receipt.
    assert!(service.commit(ticket, worker).is_err());
    assert_eq!(service.status(ticket)?, NativeStatus::Failed);
    assert_eq!(service.results().stats()?.entries, 0);
    assert!(matches!(
        service.admit(None, request()?, worker, ActionMode::Reuse, BTreeMap::new())?,
        NativeAdmission::Compile { .. }
    ));
    drop(service);
    Ok(())
}

#[test]
fn tree_upload_saturation_is_retryable_and_does_not_consume_admission() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = ingress_service(NativeStore::open(dir.path())?)?;
    let client = test_peer(2);
    let tree = input_tree(&[
        ("obj", b"object"),
        ("stdout", b"stdout"),
        ("stderr", b"stderr"),
    ])?;
    let blob = |bytes: &[u8]| BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    };
    let (object, stdout, stderr) = (blob(b"object"), blob(b"stdout"), blob(b"stderr"));
    let offer = service.offer(Ticket(rand::random()), client, tree.clone())?;
    let first = service.prepare_upload(offer.ticket, client, object, BlobEncoding::Raw)?;
    let second = service.prepare_upload(offer.ticket, client, stdout, BlobEncoding::Raw)?;
    let refused = service.prepare_upload(offer.ticket, client, stderr, BlobEncoding::Raw);
    assert!(matches!(refused, Err(error) if error.is::<NativeServiceBusy>()));
    service.renew(offer.ticket)?;
    assert!(run(service.commit(offer.ticket)).is_err());
    drop(first);
    upload_encoded(&service, offer.ticket, client, stderr, b"stderr")?;
    drop(second);
    upload_encoded(&service, offer.ticket, client, stdout, b"stdout")?;
    upload_encoded(&service, offer.ticket, client, object, b"object")?;
    assert_eq!(run(service.commit(offer.ticket))?, tree.id()?);
    Ok(())
}

fn managed_ingress(
    directory: &std::path::Path,
    resident: u64,
) -> Result<(NativeStore, Arc<crate::TreeIngress>)> {
    let store = NativeStore::open_managed(
        1,
        directory,
        directory,
        crate::SpacePolicy {
            min_available_bytes: 1,
            target_available_bytes: 1,
            max_resident_bytes: Some(resident),
            target_resident_bytes: Some(resident),
            max_evictions_per_pass: 8,
            gc_batch: 8,
        },
    )?;
    let service = ingress_service(store.clone())?;
    Ok((store, service))
}

fn footprint(directory: &std::path::Path, parts: &[&[u8]]) -> Result<u64> {
    let probe_dir = tempfile::tempdir_in(directory)?;
    let probe = NativeStore::open(probe_dir.path())?;
    let bytes = parts.iter().try_fold(0_u64, |sum, &part| {
        Ok::<_, anyhow::Error>(sum + probe.stage(part)?.allocated_bytes())
    })?;
    drop(probe);
    probe_dir.close()?;
    Ok(bytes)
}

#[test]
fn competing_trees_reserve_complete_missing_closures_and_retry() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let footprint = footprint(dir.path(), &[b"object", b"stdout"])?;
    let (store, service) = managed_ingress(dir.path(), footprint)?;
    let client = test_peer(2);
    let first = input_tree(&[("obj", b"object"), ("stdout", b"stdout")])?;
    let second = input_tree(&[("obj", b"second"), ("stderr", b"stderr")])?;
    let a = service
        .offer(Ticket(rand::random()), client, first.clone())?
        .ticket;
    let b = service
        .offer(Ticket(rand::random()), client, second.clone())?
        .ticket;
    let member_forecast = store.staging_forecast(6, NativeStore::physical_encoding())?;
    assert_eq!(
        store.space_status()?.forecast_bytes,
        Some(4 * member_forecast)
    );
    let blob = |bytes: &[u8]| BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    };
    drop(service.prepare_upload(a, client, blob(b"object"), BlobEncoding::Raw)?);
    assert_eq!(
        store.space_status()?.forecast_bytes,
        Some(4 * member_forecast)
    );
    upload_encoded(&service, a, client, blob(b"object"), b"object")?;
    upload_encoded(&service, b, client, blob(b"second"), b"second")?;
    let partial = store.space_status()?;
    assert_eq!(partial.forecast_bytes, Some(2 * member_forecast));
    assert_eq!(partial.reserved_bytes, Some(0));
    upload_encoded(&service, a, client, blob(b"stdout"), b"stdout")?;
    upload_encoded(&service, b, client, blob(b"stderr"), b"stderr")?;
    let complete = store.space_status()?;
    assert_eq!(complete.forecast_bytes, Some(0));
    assert_eq!(complete.reserved_bytes, Some(0));
    assert_eq!(complete.staged_bytes, Some(footprint * 2));
    assert_eq!(run(service.commit(a))?, first.id()?);
    let refused = run(service.commit(b));
    assert!(matches!(refused, Err(error) if error.is::<crate::StageSpaceExhausted>()));
    assert_eq!(store.space_status()?.staged_bytes, Some(footprint));
    service.release(a)?;
    store.maintain_space()?;
    assert_eq!(run(service.commit(b))?, second.id()?);
    let done = store.space_status()?;
    assert_eq!(done.reserved_bytes, Some(0));
    assert_eq!(done.staged_bytes, Some(0));
    assert_eq!(done.forecast_bytes, Some(0));
    Ok(())
}

#[test]
fn concurrent_duplicate_tree_blobs_fit_one_resident_allocation() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let footprint = footprint(dir.path(), &[b"object"])?;
    let (store, service) = managed_ingress(dir.path(), footprint)?;
    let client = test_peer(2);
    let blob = BlobRef {
        id: ContentId::of(b"object"),
        size: 6,
    };
    let mut tickets = Vec::new();
    for name in ["first", "second"] {
        let tree = input_tree(&[(name, b"object")])?;
        let offer = service.offer(Ticket(rand::random()), client, tree.clone())?;
        assert_eq!(offer.missing, vec![blob]);
        upload_encoded(&service, offer.ticket, client, blob, b"object")?;
        tickets.push((offer.ticket, tree.id()?));
    }
    assert_eq!(store.space_status()?.staged_bytes, Some(2 * footprint));
    for (ticket, id) in tickets {
        assert_eq!(run(service.commit(ticket))?, id);
    }
    let stats = store.stats()?;
    assert_eq!(stats.blobs, 1);
    assert_eq!(stats.allocated_bytes, footprint);
    let space = store.space_status()?;
    assert_eq!(space.forecast_bytes, Some(0));
    assert_eq!(space.reserved_bytes, Some(0));
    assert_eq!(space.staged_bytes, Some(0));
    Ok(())
}

#[test]
fn transfer_larger_than_resident_budget_is_not_retryable() -> Result<()> {
    let dir = crate::store::immediate_allocation_tempdir()?;
    let (store, service) = managed_ingress(dir.path(), 10)?;
    let client = test_peer(2);
    let tree = input_tree(&[("obj", b"object"), ("stdout", b"stdout")])?;
    let offer = service.offer(Ticket(rand::random()), client, tree)?;
    for bytes in [b"object", b"stdout"] {
        upload_encoded(
            &service,
            offer.ticket,
            client,
            BlobRef {
                id: ContentId::of(bytes),
                size: 6,
            },
            bytes,
        )?;
    }
    assert!(
        matches!(run(service.commit(offer.ticket)), Err(error) if error.is::<crate::StageSpaceTooLarge>())
    );
    service.release(offer.ticket)?;
    assert_eq!(store.space_status()?.staged_bytes, Some(0));
    assert_eq!(store.space_status()?.reserved_bytes, Some(0));
    Ok(())
}

#[test]
fn transfer_forecast_includes_empty_blob_and_distinct_small_inodes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (store, service) = managed_ingress(dir.path(), u64::MAX)?;
    let owner = test_peer(2);
    let tree = input_tree(&[("empty", b""), ("a", b"a"), ("b", b"b")])?;
    let offer = service.offer(Ticket(rand::random()), owner, tree.clone())?;
    let forecast = offer.missing.iter().try_fold(0_u64, |sum, blob| {
        Ok::<_, anyhow::Error>(
            sum + store.staging_forecast(blob.size, NativeStore::physical_encoding())?,
        )
    })?;
    assert_eq!(offer.missing.len(), 3);
    assert_eq!(store.space_status()?.forecast_bytes, Some(forecast));
    for bytes in [b"".as_slice(), b"a", b"b"] {
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        };
        upload_encoded(&service, offer.ticket, owner, blob, bytes)?;
    }
    assert_eq!(store.space_status()?.forecast_bytes, Some(0));
    assert_eq!(run(service.commit(offer.ticket))?, tree.id()?);
    service.release(offer.ticket)?;
    assert_eq!(store.space_status()?.reserved_bytes, Some(0));
    Ok(())
}

#[test]
fn cancelled_transfer_retains_budget_until_active_upload_is_dropped() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (store, service) = managed_ingress(dir.path(), 12)?;
    let client = test_peer(2);
    let offer = service.offer(
        Ticket(rand::random()),
        client,
        input_tree(&[("obj", b"object")])?,
    )?;
    let upload =
        service.prepare_upload(offer.ticket, client, offer.missing[0], BlobEncoding::Raw)?;
    service.release(offer.ticket)?;
    assert_eq!(
        store.space_status()?.forecast_bytes,
        Some(store.staging_forecast(6, NativeStore::physical_encoding())?)
    );
    drop(upload);
    assert_eq!(store.space_status()?.forecast_bytes, Some(0));
    Ok(())
}

#[test]
fn semantic_reuse_does_not_weaken_execution_verification() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let mut first = request()?;
    first.result_fingerprint = Some(ActionFingerprint {
        schema: "compiler-test".into(),
        components: BTreeMap::from([("source".into(), ContentId::of(b"input"))]),
    });
    let mut second = first.clone();
    second
        .fingerprint
        .components
        .insert("environment/noise".into(), ContentId::of(b"job two"));
    assert_ne!(first, second);
    assert_eq!(
        first.action_fingerprint()?.key()?,
        second.action_fingerprint()?.key()?
    );
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        first.clone(),
        worker,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected compilation")
    };
    service.verify_execution(ticket, worker, &first)?;
    assert!(service.verify_execution(ticket, worker, &second).is_err());
    assert!(matches!(
        service.admit(
            None,
            second.clone(),
            Publisher::Client,
            ActionMode::Reuse,
            BTreeMap::new()
        )?,
        NativeAdmission::InFlight { producer: None, .. }
    ));
    let output = manifest(b"object");
    let blob = output.outputs["obj"].test_file_blob();
    service.begin(ticket, worker, output.clone())?;
    service.publish_worker(ticket, &output, &[(blob, b"object")])?;
    assert_eq!(service.commit(ticket, worker)?, output);
    let owner = test_peer(3);
    let hit = service.open_admission(owner)?;
    let decision = run(service.sessions.admit(
        hit,
        owner,
        None,
        second,
        ActionMode::Reuse.into(),
        BTreeMap::new(),
    ))?;
    assert_eq!(
        decision.owner(),
        Some(AdmissionOwnerEvidence::Hit {
            result: output.id()?,
            worker: test_peer(1),
            logical_bytes: 6,
            blobs: 1,
        })
    );
    let NativeAdmission::Hit {
        ticket: actual,
        manifest,
        ..
    } = decision.into_reply()
    else {
        bail!("expected semantic hit")
    };
    assert_eq!(actual, hit);
    assert_eq!(manifest, output);
    service.close(hit, Publisher::Client)?;
    service.close(ticket, Publisher::Client)?;
    drop(service);
    Ok(())
}

#[test]
fn verified_hit_still_enforces_logical_materialization_limit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let request = request()?;
    let fingerprint = request.action_fingerprint()?;
    let data = vec![b'x'; 600];
    let staged = service.worker.stage(data.as_slice())?;
    let blob = staged.reference();
    let output = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([("obj".into(), Artifact::File { blob, mode: None })]),
        stdout: Some(blob),
        stderr: None,
    };
    assert_eq!(output.blobs()?.values().sum::<u64>(), 600);
    assert_eq!(output.logical_bytes()?, 1200);
    service
        .worker
        .publish(&fingerprint, &output, vec![staged], ActionMode::Reuse)?;
    // Seed a genuine exact owner receipt independent of current session
    // limits (e.g. a result retained before a tighter configuration).
    run(async {
        let crate::OwnerAdmission::Compile(permit) = service
            .results()
            .admit(None, fingerprint, ActionMode::Reuse)
            .await?
        else {
            bail!("expected owner compile permit");
        };
        drop(
            permit
                .publish(test_peer(1), VerifiedResult::new(output)?)
                .await?,
        );
        Ok::<_, anyhow::Error>(())
    })?;
    let result = service.admit(
        None,
        request,
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    );
    drop(service);
    assert!(
        matches!(result, Err(error) if format!("{error:#}").contains("native result logical byte limit exceeded"))
    );
    Ok(())
}

#[test]
fn worker_publication_and_client_download_are_bound_to_ticket() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let other_worker = Publisher::Worker {
        peer: test_peer(2),
        job: 42,
    };
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request()?,
        worker,
        ActionMode::Reuse,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected compilation");
    };
    assert!(matches!(
        service.admit(
            None,
            request()?,
            Publisher::Client,
            ActionMode::Reuse,
            std::collections::BTreeMap::new()
        )?,
        NativeAdmission::InFlight { producer: None, .. }
    ));
    let output = manifest(b"object");
    let blob = output.outputs["obj"].test_file_blob();
    assert!(service.begin(ticket, other_worker, output.clone()).is_err());
    assert!(
        service
            .begin(ticket, Publisher::Client, output.clone())
            .is_err()
    );
    service.begin(ticket, worker, output.clone())?;
    assert!(upload_encoded(&service.ingress, ticket, test_peer(1), blob, b"object").is_err());
    assert!(
        service
            .publish_worker(ticket, &output, &[(blob, b"wrong!")])
            .is_err()
    );
    service.publish_worker(ticket, &output, &[(blob, b"object")])?;
    service.begin(ticket, worker, output.clone())?;
    assert_eq!(service.commit(ticket, worker)?, output);
    assert_eq!(service.commit(ticket, worker)?, output);
    assert_eq!(service.status(ticket)?, NativeStatus::Ready(output.clone()));
    let mut file = decoded_download(&service, ticket, Publisher::Client, blob.id)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"object");
    let key = request()?.action_fingerprint()?.key()?;
    assert_eq!(service.results().stats()?.entries, 1);
    let NativeAdmission::Hit {
        ticket: second,
        manifest,
        ..
    } = service.admit(
        None,
        request()?,
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected hit")
    };
    assert_eq!(manifest, output);
    assert!(matches!(
        service.worker.evict(key)?,
        Eviction::Removed { .. }
    ));
    service.worker.collect_garbage(8)?;
    assert!(service.worker.open_available_physical(blob)?.is_some());
    service.close(ticket, Publisher::Client)?;
    assert!(service.worker.open_available_physical(blob)?.is_some());
    service.close(second, Publisher::Client)?;
    assert!(service.status(second).is_err());
    drop(service);
    Ok(())
}

#[test]
fn abandoned_and_failed_sessions_release_exclusive_compilation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request()?,
        Publisher::Client,
        ActionMode::Reuse,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected compilation");
    };
    {
        let session = service.get(ticket)?;
        NativeSessions::lock(&session)?.expires = Instant::now();
    }
    assert_eq!(service.reap()?, 1);
    assert!(service.status(ticket).is_err());
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request()?,
        Publisher::Client,
        ActionMode::Reuse,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected compilation after expiration");
    };
    service.fail(ticket, Publisher::Client)?;
    assert_eq!(service.status(ticket)?, NativeStatus::Failed);
    assert!(matches!(
        service.admit(
            None,
            request()?,
            Publisher::Client,
            ActionMode::Reuse,
            std::collections::BTreeMap::new()
        )?,
        NativeAdmission::Compile { .. }
    ));
    drop(service);
    Ok(())
}

#[test]
fn result_contract_and_limits_control_publication() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request()?,
        worker,
        ActionMode::Reuse,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected compilation");
    };
    let mut invalid = manifest(b"data");
    invalid.outputs.clear();
    assert!(service.begin(ticket, worker, invalid).is_err());
    let too_large = manifest(&[0; 1025]);
    assert!(service.begin(ticket, worker, too_large).is_err());
    let first = manifest(b"first");
    service.begin(ticket, worker, first)?;
    assert!(service.begin(ticket, worker, manifest(b"second")).is_err());
    service.close(ticket, Publisher::Client)?;
    assert!(matches!(
        service.admit(
            None,
            request()?,
            Publisher::Client,
            ActionMode::Reuse,
            std::collections::BTreeMap::new()
        )?,
        NativeAdmission::Compile { .. }
    ));
    drop(service);
    Ok(())
}

impl NativeSessions {
    fn schedule(
        &self,
        ticket: Ticket,
        request: &ActionRequest,
        requester: crate::PeerId,
        selection: DeliverySelection,
        allocate: impl FnOnce(
            &PlacementInputs,
            &[Arc<BTreeMap<ContentId, u64>>],
        ) -> Result<ScheduleReply>,
    ) -> Result<ScheduleReply> {
        let prepared = self.prepare_schedule(ticket, request, requester, selection)?;
        match prepared {
            SchedulePreparation::Replay(reply) => Ok(reply),
            SchedulePreparation::Dispatch(reservation) => {
                let placement = reservation.placement_inputs();
                let reply = allocate(placement, &placement.trees)?;
                reservation.finish(reply)
            }
        }
    }
}

fn full_placement_blobs(placement: &PlacementInputs) -> Arc<BTreeMap<ContentId, u64>> {
    Arc::new(
        crate::merge_blob_maps(placement.trees.iter().map(AsRef::as_ref))
            .map(|(&id, &size)| (id, size))
            .collect(),
    )
}

type PlacementFixture = (
    ExecutionRoot,
    BTreeMap<TreeId, TreeManifest>,
    BTreeMap<ContentId, u64>,
);

fn placement_fixture() -> Result<PlacementFixture> {
    // Two actual large manifests: 8,192 references, 6,144 distinct blobs.
    // Equal content at different paths must contribute only one extent.
    let tree = |prefix: &str, range: std::ops::Range<u32>| -> Result<TreeManifest> {
        let parts: Vec<_> = range
            .map(|index| (format!("{prefix}-{index}"), index.to_le_bytes()))
            .collect();
        input_tree(
            &parts
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
                .collect::<Vec<_>>(),
        )
    };
    let first = tree("a", 0..4096)?;
    let second = tree("b", 2048..6144)?;
    let first_id = first.id()?;
    let second_id = second.id()?;
    let recipe = TreeRecipe::union(first.root, [first_id, second_id]);
    let root = recipe.compose(&BTreeMap::from([(first_id, &first), (second_id, &second)]))?;
    let expected = (0_u32..6144)
        .map(|index| (ContentId::of(&index.to_le_bytes()), 4))
        .collect();
    Ok((
        ExecutionRoot {
            id: root.id()?,
            recipe,
        },
        BTreeMap::from([(first_id, first), (second_id, second)]),
        expected,
    ))
}

fn preparation_counts(service: &NativeSessions) -> (usize, usize) {
    use std::sync::atomic::Ordering;
    (
        service
            .preparation_counts
            .placement_closures
            .load(Ordering::Relaxed),
        service
            .preparation_counts
            .placement_entries
            .load(Ordering::Relaxed),
    )
}

#[test]
fn placement_retries_preserve_overlapping_input_tree_closures() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service_with_limits(
        dir.path(),
        1024 * 1024,
        SessionLimits {
            max_tree_blobs: 10_000,
            ..test_session_limits()
        },
    )?;
    let (root, declared, expected) = placement_fixture()?;
    let mut request = request()?;
    request.root = root;
    request.input_trees = declared.keys().copied().collect();
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        declared,
    )?
    else {
        bail!("expected compilation");
    };
    assert_eq!(preparation_counts(&service), (0, 0));
    let SchedulePreparation::Dispatch(reservation) =
        service.prepare_schedule(ticket, &request, test_peer(9), selection())?
    else {
        bail!("expected placement reservation");
    };
    let placement = Arc::clone(reservation.placement_inputs());
    assert_eq!(full_placement_blobs(&placement).as_ref(), &expected);
    assert_eq!(
        placement.totals(),
        (expected.values().sum::<u64>(), expected.len() as u64)
    );
    assert_eq!(placement.trees.len(), 2);
    assert!(placement.trees.iter().all(|tree| tree.len() == 4096));
    assert!(placement.query.get().is_none());
    let encoded = placement
        .package_query(&full_placement_blobs(&placement))
        .encoded()?;
    assert_eq!(
        sccache_binary_codec::decode::<Vec<BlobRef>>(&encoded, encoded.len() as u64)?,
        expected
            .iter()
            .map(|(&id, &size)| BlobRef { id, size })
            .collect::<Vec<_>>(),
    );
    // A concurrent request cannot allocate or build a second closure while
    // the first attempt owns the dispatch intent.
    std::thread::scope(|scope| {
        let service = &service;
        let request = &request;
        scope
            .spawn(move || {
                assert!(matches!(
                    service.prepare_schedule(ticket, request, test_peer(9), selection()),
                    Err(error) if error.is::<NativeServiceBusy>()
                ));
            })
            .join()
            .map_err(|_| anyhow!("concurrent allocation panicked"))?;
        Ok::<(), anyhow::Error>(())
    })?;
    drop(reservation); // cancelled transport future
    verify_placement_retry_failures(&service, &request, ticket, &placement, &encoded)?;
    let allocation = WorkerAllocation {
        peer: test_peer(1),
        worker_name: None,
        routes: sccache_peer_identity::RouteSet::new("127.0.0.1:10501".parse()?, []),
        job: 42,
        auth: "proof".into(),
    };
    let assigned = ScheduleReply::Assigned(allocation);
    let SchedulePreparation::Dispatch(reservation) =
        service.prepare_schedule(ticket, &request, test_peer(9), selection())?
    else {
        bail!("expected successful retry");
    };
    assert!(Arc::ptr_eq(&placement, reservation.placement_inputs()));
    assert_eq!(reservation.finish(assigned.clone())?, assigned);
    // Successful dispatch releases the retained placement preparation.
    assert_eq!(Arc::strong_count(&placement), 1);
    let publisher = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let output = manifest(b"object");
    let blob = output.outputs["obj"].test_file_blob();
    service.begin(ticket, publisher, output.clone())?;
    service.publish_worker(ticket, &output, &[(blob, b"object")])?;
    service.commit(ticket, publisher)?;
    assert!(matches!(
        service.prepare_schedule(ticket, &request, test_peer(9), selection())?,
        SchedulePreparation::Replay(reply) if reply == assigned
    ));
    assert_eq!(preparation_counts(&service), (1, 4096));
    service.close(ticket, Publisher::Client)?;
    drop(service);
    Ok(())
}

fn verify_placement_retry_failures(
    service: &TestService,
    request: &ActionRequest,
    ticket: Ticket,
    placement: &Arc<PlacementInputs>,
    encoded: &bytes::Bytes,
) -> Result<()> {
    for attempt in 0..2 {
        let selection = if attempt == 0 {
            DeliverySelection {
                outputs: BTreeSet::new(),
                ..selection()
            }
        } else {
            selection()
        };
        let SchedulePreparation::Dispatch(reservation) =
            service.prepare_schedule(ticket, request, test_peer(9), selection)?
        else {
            bail!("expected retry reservation");
        };
        assert!(Arc::ptr_eq(placement, reservation.placement_inputs()));
        assert_eq!(
            reservation
                .placement_inputs()
                .package_query(&full_placement_blobs(placement))
                .encoded()?
                .as_ptr(),
            encoded.as_ptr()
        );
        assert_eq!(preparation_counts(service), (1, 4096));
        if attempt == 0 {
            drop(reservation);
        } else {
            let reply = ScheduleReply::Unavailable {
                message: "no capacity".into(),
            };
            assert_eq!(reservation.finish(reply.clone())?, reply);
        }
    }
    for error in [
        anyhow::Error::from(NativeServiceBusy),
        anyhow!("transport failed"),
    ] {
        let result = service.schedule(
            ticket,
            request,
            test_peer(9),
            selection(),
            |blobs, trees| {
                assert!(std::ptr::eq(blobs, placement.as_ref()));
                assert!(std::ptr::eq(trees, placement.trees.as_ref()));
                Err(error)
            },
        );
        assert!(result.is_err());
        assert_eq!(preparation_counts(service), (1, 4096));
    }
    let mut changed = request.clone();
    changed.root.id = TreeId([0; 32]);
    assert!(
        service
            .prepare_schedule(ticket, &changed, test_peer(9), selection())
            .is_err()
    );
    let wrong = DeliverySelection {
        outputs: BTreeSet::from(["unknown".into()]),
        ..selection()
    };
    assert!(
        service
            .prepare_schedule(ticket, request, test_peer(9), wrong)
            .is_err()
    );
    Ok(())
}

#[test]
fn placement_new_input_declaration_builds_a_new_union() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service_with_limits(
        dir.path(),
        1024 * 1024,
        SessionLimits {
            max_tree_blobs: 10_000,
            ..test_session_limits()
        },
    )?;
    let (root, declared, expected) = placement_fixture()?;
    let mut request = request()?;
    request.root = root;
    request.input_trees = declared.keys().copied().collect();
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        declared.clone(),
    )?
    else {
        bail!("expected compilation");
    };
    let SchedulePreparation::Dispatch(reservation) =
        service.prepare_schedule(ticket, &request, test_peer(9), selection())?
    else {
        bail!("expected placement");
    };
    let original = Arc::clone(reservation.placement_inputs());
    service.close(ticket, Publisher::Client)?;
    assert!(
        reservation
            .finish(ScheduleReply::Unavailable {
                message: "cancelled".into()
            })
            .is_err()
    );

    let (id, tree) = declared.into_iter().next().context("missing input")?;
    request.root = ExecutionRoot {
        id,
        recipe: TreeRecipe::union(tree.root, [id]),
    };
    request.input_trees = BTreeSet::from([id]);
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::from([(id, tree)]),
    )?
    else {
        bail!("expected replacement compilation");
    };
    let SchedulePreparation::Dispatch(reservation) =
        service.prepare_schedule(ticket, &request, test_peer(9), selection())?
    else {
        bail!("expected replacement placement");
    };
    let placement = reservation.placement_inputs();
    assert!(!Arc::ptr_eq(&original, placement));
    assert_eq!(placement.totals().1, 4096);
    assert!(
        full_placement_blobs(placement)
            .iter()
            .all(|(id, size)| expected.get(id) == Some(size))
    );
    assert_eq!(preparation_counts(&service), (2, 4096));
    drop(reservation);
    service.close(ticket, Publisher::Client)?;
    drop(service);
    Ok(())
}

#[test]
fn unassigned_origin_cannot_execute_or_publish_an_action() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let request = request()?;
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected compilation")
    };
    let output = manifest(b"object");
    let blob = output.outputs["obj"].test_file_blob();
    assert!(
        service
            .verify_execution(ticket, Publisher::Client, &request)
            .is_err()
    );
    assert!(service.inputs_staged(ticket, Publisher::Client).is_err());
    assert!(
        service
            .open_tree(
                *request.input_trees.iter().next().context("missing tree")?,
                Publisher::Client,
                ticket
            )
            .is_err()
    );
    assert!(service.begin(ticket, Publisher::Client, output).is_err());
    assert!(
        service
            .ingress
            .prepare_upload(ticket, test_peer(2), blob, BlobEncoding::Raw)
            .is_err()
    );
    assert!(service.commit(ticket, Publisher::Client).is_err());
    service.close(ticket, Publisher::Client)?;
    drop(service);
    Ok(())
}

#[test]
fn worker_replacement_revokes_only_exact_unfinished_allocations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let worker = test_peer(1);
    let action = request()?;
    let assign = |ticket, job| -> Result<()> {
        service.schedule(ticket, &action, test_peer(9), selection(), |_, _| {
            Ok(ScheduleReply::Assigned(WorkerAllocation {
                worker_name: Some("fixture-worker".into()),
                peer: worker,
                routes: sccache_peer_identity::RouteSet::new("127.0.0.1:10501".parse()?, []),
                job,
                auth: "proof".into(),
            }))
        })?;
        Ok(())
    };
    let admit = || {
        service.admit(
            None,
            action.clone(),
            Publisher::Client,
            ActionMode::Reuse,
            BTreeMap::new(),
        )
    };
    let NativeAdmission::Compile { ticket } = admit()? else {
        bail!("expected compilation");
    };
    assign(ticket, 42)?;
    let claim = crate::wire::ReceiptClaim { ticket, job: 42 };
    service.revoke_worker_job(test_peer(2), claim)?;
    service.revoke_worker_job(worker, crate::wire::ReceiptClaim { ticket, job: 43 })?;
    assert_eq!(service.status(ticket)?, NativeStatus::Compiling);
    service.revoke_worker_job(worker, claim)?;
    assert_eq!(
        service
            .status(ticket)
            .unwrap_err()
            .downcast_ref::<NativeLeaseRejected>(),
        Some(&NativeLeaseRejected::Expired)
    );
    let NativeAdmission::Compile {
        ticket: replacement,
    } = admit()?
    else {
        bail!("lost allocation must release single-flight ownership");
    };
    assign(replacement, 43)?;
    service.revoke_worker_job(worker, claim)?;
    assert_eq!(service.status(replacement)?, NativeStatus::Compiling);
    let publisher = Publisher::Worker {
        peer: worker,
        job: 43,
    };
    let result = manifest(b"object");
    let blob = result.outputs["obj"].test_file_blob();
    service.begin(replacement, publisher, result.clone())?;
    service.publish_worker(replacement, &result, &[(blob, b"object")])?;
    assert_eq!(service.commit(replacement, publisher)?, result);
    service.revoke_worker_job(
        worker,
        crate::wire::ReceiptClaim {
            ticket: replacement,
            job: 43,
        },
    )?;
    assert_eq!(service.status(replacement)?, NativeStatus::Ready(result));
    Ok(())
}

fn negotiated_tree_fixture(bytes: [&[u8]; 3]) -> Result<(ResultManifest, [BlobRef; 3])> {
    let blobs = bytes.map(|data| BlobRef {
        id: ContentId::of(data),
        size: data.len() as u64,
    });
    let mut tree = empty_root();
    for index in 0..512 {
        tree.entries.insert(
            crate::TreePath::new(format!("file-{index:04}").into_bytes())?,
            crate::TreeEntry::File {
                blob: blobs[index % 2],
                metadata: TreeMetadata::compiler_file(0o644),
            },
        );
    }
    let result = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([
            ("obj".into(), Artifact::Tree(tree)),
            (
                "extra".into(),
                Artifact::File {
                    blob: blobs[2],
                    mode: None,
                },
            ),
        ]),
        stdout: Some(blobs[0]),
        stderr: None,
    };
    Ok((result, blobs))
}

fn admit_tree_result(service: &TestService) -> Result<(Ticket, Publisher)> {
    let mut request = request()?;
    request
        .required_outputs
        .insert("obj".into(), crate::OutputKind::Tree);
    request
        .optional_outputs
        .insert("extra".into(), crate::OutputKind::File);
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected compilation");
    };
    let worker = test_peer(1);
    service.schedule(ticket, &request, test_peer(9), selection(), |_, _| {
        Ok(ScheduleReply::Assigned(WorkerAllocation {
            worker_name: None,
            peer: worker,
            routes: sccache_peer_identity::RouteSet::new("127.0.0.1:10501".parse()?, []),
            job: 42,
            auth: "proof".into(),
        }))
    })?;
    let publisher = Publisher::Worker {
        peer: worker,
        job: 42,
    };
    Ok((ticket, publisher))
}

#[test]
fn negotiated_tree_result_shares_validated_metadata_through_commit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service_with_limits(
        dir.path(),
        1024 * 1024,
        SessionLimits {
            max_result_bytes: 4096,
            ..test_session_limits()
        },
    )?;
    let (ticket, publisher) = admit_tree_result(&service)?;
    let Publisher::Worker { peer: worker, .. } = publisher else {
        bail!("expected worker");
    };
    let bytes = [b"a".as_slice(), b"b", b"ccc"];
    let (result, blobs) = negotiated_tree_fixture(bytes)?;
    let parts = [
        (blobs[0], bytes[0]),
        (blobs[1], bytes[1]),
        (blobs[2], bytes[2]),
    ];
    service.begin(ticket, publisher, result.clone())?;
    let session = service.get(ticket)?;
    let preview = Arc::clone(
        NativeSessions::lock(&session)?
            .negotiated_result()
            .context("missing negotiated result")?,
    );
    assert_eq!(preview.logical_bytes(), 516);
    assert_eq!(preview.distinct_bytes(), 5);
    assert_eq!(preview.selected_content(&selection().outputs), (2, 2));
    service.begin(ticket, publisher, result.clone())?;
    assert!(Arc::ptr_eq(
        &preview,
        NativeSessions::lock(&session)?
            .negotiated_result()
            .context("duplicate declaration lost preview")?
    ));
    for blob in blobs {
        assert_eq!(
            service.authorize_blob_sources(ticket, Publisher::Client, &[blob])?,
            vec![Some(worker)]
        );
    }
    assert!(
        service
            .authorize_blob_sources(
                ticket,
                Publisher::Client,
                &[BlobRef {
                    size: 2,
                    ..blobs[0]
                }]
            )
            .is_err()
    );
    let mut changed = result.clone();
    changed.stderr = Some(blobs[1]);
    assert!(service.begin(ticket, publisher, changed).is_err());
    service.publish_worker(ticket, &result, &parts)?;
    assert_eq!(service.commit(ticket, publisher)?, result);
    assert_eq!(service.commit(ticket, publisher)?, result);
    let verified = {
        let state = NativeSessions::lock(&session)?;
        let Phase::Ready(Ready::Result(lease)) = &state.phase else {
            bail!("result not committed");
        };
        let verified = lease.verified_manifest();
        drop(state);
        verified
    };
    assert!(Arc::ptr_eq(&preview, &verified));
    let observation = ClientDeliveryObservation {
        selected_bytes: 2,
        direct_bytes: 2,
        unique_blobs: 2,
        ..Default::default()
    };
    let receipt = service
        .record_client_delivery(ticket, test_peer(9), observation)?
        .context("missing delivery receipt")?;
    assert_eq!(receipt.result_bytes, 5);
    assert!(
        service
            .record_client_delivery(ticket, test_peer(9), observation)?
            .is_none()
    );
    drop(service);
    Ok(())
}

#[test]
fn delegation_and_publisher_renewal_are_exclusive() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request()?,
        Publisher::Client,
        ActionMode::Reuse,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected compilation");
    };
    let worker = test_peer(1);
    let allocation = WorkerAllocation {
        worker_name: Some("fixture-worker".into()),
        peer: worker,
        routes: sccache_peer_identity::RouteSet::new("127.0.0.1:10501".parse()?, []),
        job: 42,
        auth: "proof".into(),
    };
    let expected = ScheduleReply::Assigned(allocation);
    assert_eq!(
        service.schedule(ticket, &request()?, test_peer(9), selection(), |_, _| Ok(
            expected.clone()
        ))?,
        expected
    );
    assert_eq!(
        service.schedule(
            ticket,
            &request()?,
            test_peer(9),
            selection(),
            |_, _| bail!("duplicate allocation")
        )?,
        expected
    );
    let changed = verify_delegation_rejections(&service, ticket)?;
    service.renew(
        ticket,
        Publisher::Worker {
            peer: worker,
            job: 42,
        },
    )?;
    let session = service.get(ticket)?;
    let expiry = NativeSessions::lock(&session)?.expires;
    assert_eq!(service.status(ticket)?, NativeStatus::Compiling);
    assert_eq!(NativeSessions::lock(&session)?.expires, expiry);
    let publisher = Publisher::Worker {
        peer: worker,
        job: 42,
    };
    let result = manifest(b"object");
    service.begin(ticket, publisher, result.clone())?;
    let missing = vec![result.outputs["obj"].test_file_blob()];
    assert_eq!(
        service.status_with_preview(ticket, true)?,
        NativeStatus::Negotiated(result.clone())
    );
    assert_eq!(
        service.authorize_blob_sources(ticket, Publisher::Client, &missing)?,
        vec![Some(worker)]
    );
    service.renew(ticket, Publisher::Client)?;

    assert_eq!(
        service.schedule(
            ticket,
            &request()?,
            test_peer(9),
            selection(),
            |_, _| bail!("duplicate assignment")
        )?,
        expected
    );
    assert_eq!(missing.len(), 1);
    service.publish_worker(ticket, &result, &[(missing[0], b"object")])?;
    assert_eq!(service.commit(ticket, publisher)?, result);
    verify_delivery_receipt(&service, ticket, worker)?;
    // A worker can finish while the original schedule response is lost.
    assert_eq!(
        service.schedule(
            ticket,
            &request()?,
            test_peer(9),
            selection(),
            |_, _| bail!("duplicate assignment after commit")
        )?,
        expected
    );
    assert!(
        service
            .schedule(ticket, &changed, test_peer(9), selection(), |_, _| bail!(
                "wrong declaration after commit"
            ))
            .is_err()
    );

    verify_failed_publication(&service, &expected, publisher, worker, result, &missing)?;
    drop(service);
    Ok(())
}

fn verify_delegation_rejections(service: &TestService, ticket: Ticket) -> Result<ActionRequest> {
    assert!(service.renew(ticket, Publisher::Client).is_err());
    assert!(
        service
            .schedule(
                ticket,
                &request()?,
                test_peer(9),
                DeliverySelection {
                    outputs: BTreeSet::new(),
                    ..selection()
                },
                |_, _| bail!("selection changed")
            )
            .is_err()
    );
    assert!(
        service
            .schedule(
                ticket,
                &request()?,
                test_peer(8),
                selection(),
                |_, _| bail!("wrong requester")
            )
            .is_err()
    );
    assert!(
        service
            .record_client_delivery(ticket, test_peer(9), ClientDeliveryObservation::default())
            .is_err()
    );
    let mut changed = request()?;
    changed
        .required_outputs
        .insert("other".into(), crate::OutputKind::File);
    assert!(
        service
            .schedule(ticket, &changed, test_peer(9), selection(), |_, _| bail!(
                "wrong declaration"
            ))
            .is_err()
    );
    Ok(changed)
}

fn verify_delivery_receipt(
    service: &TestService,
    ticket: Ticket,
    worker: crate::PeerId,
) -> Result<()> {
    let delivered = ClientDeliveryObservation {
        selected_bytes: 6,
        direct_bytes: 6,
        local_bytes: 0,
        unique_blobs: 1,
        staging_nanoseconds: 0,
    };
    assert!(
        service
            .record_client_delivery(ticket, test_peer(8), delivered)
            .is_err()
    );
    assert!(
        service
            .record_client_delivery(
                ticket,
                test_peer(9),
                ClientDeliveryObservation {
                    direct_bytes: 7,
                    ..delivered
                }
            )
            .is_err()
    );
    assert!(
        service
            .record_client_delivery(
                ticket,
                test_peer(9),
                ClientDeliveryObservation {
                    selected_bytes: 5,
                    direct_bytes: 5,
                    ..delivered
                }
            )
            .is_err()
    );
    let receipt = service
        .record_client_delivery(ticket, test_peer(9), delivered)?
        .context("missing receipt")?;
    assert_eq!(
        (
            receipt.worker,
            receipt.job,
            receipt.requester,
            receipt.observation
        ),
        (worker, 42, test_peer(9), delivered)
    );
    assert!(
        service
            .record_client_delivery(ticket, test_peer(9), delivered)?
            .is_none()
    );

    Ok(())
}

fn verify_failed_publication(
    service: &TestService,
    expected: &ScheduleReply,
    publisher: Publisher,
    worker: crate::PeerId,
    result: ResultManifest,
    missing: &[BlobRef],
) -> Result<()> {
    let mut failed = request()?;
    failed
        .fingerprint
        .components
        .insert("failed".into(), ContentId::of(b"failed"));
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        failed.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected second compilation");
    };
    assert_eq!(
        service.schedule(ticket, &failed, test_peer(9), selection(), |_, _| Ok(
            expected.clone()
        ))?,
        *expected
    );
    // The same bytes are already durable from the previous action. A
    // negotiated result can read those bytes before commit, but a subsequent
    // failed publication must never be observable as a ready result.
    service.begin(ticket, publisher, result.clone())?;
    assert_eq!(service.status(ticket)?, NativeStatus::Compiling);
    assert_eq!(
        service.status_with_preview(ticket, true)?,
        NativeStatus::Negotiated(result)
    );
    assert_eq!(
        service.authorize_blob_sources(ticket, Publisher::Client, missing)?,
        vec![Some(worker)]
    );
    let mut bytes = Vec::new();
    decoded_download(service, ticket, Publisher::Client, missing[0].id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"object");
    service.fail(ticket, publisher)?;
    assert_eq!(
        service.schedule(ticket, &failed, test_peer(9), selection(), |_, _| bail!(
            "duplicate assignment after failure"
        ))?,
        *expected
    );
    assert_eq!(service.status(ticket)?, NativeStatus::Failed);
    Ok(())
}

#[test]
fn delegation_is_nonblocking_and_retries_early_worker_verification() -> Result<()> {
    use std::{sync::mpsc, thread};
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    for accepted in [false, true] {
        let mut action = request()?;
        action.fingerprint.components.insert(
            "allocation-attempt".into(),
            ContentId::of(&[u8::from(accepted)]),
        );
        let NativeAdmission::Compile { ticket } = service.admit(
            None,
            action.clone(),
            Publisher::Client,
            ActionMode::Reuse,
            BTreeMap::new(),
        )?
        else {
            bail!("expected compilation");
        };
        let worker = WorkerAllocation {
            worker_name: Some("fixture-worker".into()),
            peer: test_peer(1),
            routes: sccache_peer_identity::RouteSet::new("127.0.0.1:10501".parse()?, []),
            job: u64::from(accepted),
            auth: "proof".into(),
        };
        let publisher = Publisher::Worker {
            peer: worker.peer,
            job: worker.job,
        };
        let expected = if accepted {
            ScheduleReply::Assigned(worker)
        } else {
            ScheduleReply::Unavailable {
                message: "assignment rejected".into(),
            }
        };
        thread::scope(|scope| -> Result<()> {
            let (start, start_rx) = mpsc::channel();
            let (done, done_rx) = mpsc::channel();
            let service = &service;
            let action = &action;
            let verifier = scope.spawn(move || -> Result<()> {
                start_rx.recv_timeout(Duration::from_secs(5))?;
                assert_eq!(service.status(ticket)?, NativeStatus::Compiling);
                service.renew(ticket, Publisher::Client)?;
                assert!(
                    service
                        .verify_execution(ticket, publisher, action)
                        .unwrap_err()
                        .is::<NativeServiceBusy>()
                );
                assert!(
                    service
                        .schedule(ticket, action, test_peer(9), selection(), |_, _| bail!(
                            "duplicate allocation"
                        ))
                        .unwrap_err()
                        .is::<NativeServiceBusy>()
                );
                assert!(
                    !service
                        .schedule(ticket, action, test_peer(8), selection(), |_, _| bail!(
                            "wrong requester"
                        ))
                        .unwrap_err()
                        .is::<NativeServiceBusy>()
                );
                done.send(())?;
                Ok(())
            });
            let reply = service.schedule(ticket, action, test_peer(9), selection(), |_, _| {
                start.send(())?;
                done_rx.recv_timeout(Duration::from_secs(5))?;
                Ok(expected.clone())
            })?;
            assert_eq!(reply, expected);
            assert_eq!(
                service.verify_execution(ticket, publisher, action).is_ok(),
                accepted
            );
            verifier
                .join()
                .map_err(|_| anyhow!("verification thread panicked"))??;
            Ok(())
        })?;
        service.close(ticket, Publisher::Client)?;
    }
    drop(service);
    Ok(())
}

#[test]
fn unconfirmed_assignment_can_be_reallocated_without_delegating_to_old_worker() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let action = request()?;
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        action.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected compilation");
    };
    let abandoned = Publisher::Worker {
        peer: test_peer(1),
        job: 41,
    };
    let replacement = WorkerAllocation {
        worker_name: Some("fixture-worker".into()),
        peer: test_peer(2),
        routes: sccache_peer_identity::RouteSet::new("127.0.0.1:10501".parse()?, []),
        job: 42,
        auth: "replacement".into(),
    };
    let active = Publisher::Worker {
        peer: replacement.peer,
        job: replacement.job,
    };
    // A worker might have accepted the RPC but never delivered its ACK.
    // The failed scheduling intent must release, without authorizing it.
    assert!(matches!(
        service.schedule(ticket, &action, test_peer(9), selection(), |_, _| {
            assert!(service.verify_execution(ticket, abandoned, &action)
                .unwrap_err().is::<NativeServiceBusy>());
            Err(NativeServiceBusy.into())
        }),
        Err(error) if error.is::<NativeServiceBusy>()
    ));
    assert!(
        service
            .verify_execution(ticket, abandoned, &action)
            .is_err()
    );
    service.renew(ticket, Publisher::Client)?;
    let expected = ScheduleReply::Assigned(replacement);
    assert_eq!(
        service.schedule(ticket, &action, test_peer(9), selection(), |_, _| Ok(
            expected.clone()
        ))?,
        expected
    );
    service.verify_execution(ticket, active, &action)?;
    assert!(
        service
            .verify_execution(ticket, abandoned, &action)
            .is_err()
    );
    assert!(service.renew(ticket, abandoned).is_err());
    assert_eq!(
        service.schedule(ticket, &action, test_peer(9), selection(), |_, _| bail!(
            "duplicate allocation"
        ))?,
        expected
    );
    service.close(ticket, Publisher::Client)
}

#[test]
fn closing_during_assignment_cannot_resurrect_the_ticket() -> Result<()> {
    use std::{sync::mpsc, thread};
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let action = request()?;
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        action.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected compilation");
    };
    let worker = WorkerAllocation {
        worker_name: Some("fixture-worker".into()),
        peer: test_peer(1),
        routes: sccache_peer_identity::RouteSet::new("127.0.0.1:10501".parse()?, []),
        job: 42,
        auth: "proof".into(),
    };
    let publisher = Publisher::Worker {
        peer: worker.peer,
        job: worker.job,
    };
    thread::scope(|scope| -> Result<()> {
        let (start, started) = mpsc::channel();
        let (done, closed) = mpsc::channel();
        let service_ref = &service;
        let cancellation = scope.spawn(move || -> Result<()> {
            started.recv_timeout(Duration::from_secs(5))?;
            service_ref.close(ticket, Publisher::Client)?;
            done.send(())?;
            Ok(())
        });
        let result = service.schedule(ticket, &action, test_peer(9), selection(), |_, _| {
            start.send(())?;
            closed.recv_timeout(Duration::from_secs(5))?;
            Ok(ScheduleReply::Assigned(worker))
        });
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("cancelled before acknowledgement")
        );
        cancellation
            .join()
            .map_err(|_| anyhow!("closer panicked"))??;
        Ok(())
    })?;
    assert!(
        service
            .verify_execution(ticket, publisher, &action)
            .is_err()
    );
    assert!(service.status(ticket).is_err());
    assert!(matches!(
        service.admit(
            None,
            action,
            Publisher::Client,
            ActionMode::Reuse,
            BTreeMap::new()
        )?,
        NativeAdmission::Compile { .. }
    ));
    drop(service);
    Ok(())
}

#[test]
fn failed_assignment_releases_intent_for_retry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let action = request()?;
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        action.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected compilation");
    };
    assert!(
        service
            .schedule(ticket, &action, test_peer(9), selection(), |_, _| bail!(
                "transport failed"
            ))
            .is_err()
    );
    let expected = ScheduleReply::Unavailable {
        message: "no capacity".into(),
    };
    assert_eq!(
        service.schedule(ticket, &action, test_peer(9), selection(), |_, _| Ok(
            expected.clone()
        ))?,
        expected
    );
    service.renew(ticket, Publisher::Client)?;
    drop(service);
    Ok(())
}

fn verify_package_plan_authorization(
    service: &NativeSessions,
    ticket: Ticket,
    worker: Publisher,
    blob: BlobRef,
) -> Result<()> {
    assert!(run(service.discover_packages(ticket, Publisher::Client, &[blob])).is_err());
    assert!(
        run(service.discover_packages(
            ticket,
            worker,
            &[BlobRef {
                id: ContentId::of(b"unrelated"),
                size: 9,
            }]
        ))
        .is_err()
    );
    assert!(run(service.discover_packages(ticket, worker, &[blob, blob])).is_err());
    assert!(
        run(service.discover_packages(ticket, worker, &[blob]))?
            .catalog
            .is_empty()
    );
    let arbitrary = crate::wire::ArchiveSelection {
        blob,
        owner: test_peer(9),
    };
    assert!(run(service.pin_packages(ticket, worker, &[arbitrary])).is_err());
    assert!(run(service.pin_packages(ticket, Publisher::Client, &[])).is_err());
    assert_eq!(run(service.pin_packages(ticket, worker, &[]))?, []);
    Ok(())
}

fn import_fixture_package(
    store: &NativeStore,
    bytes: &[u8],
) -> Result<(crate::VerifiedPackage, BlobRef)> {
    use crate::{ArchiveLength, PackageCompression, PackageDecoder, PackagePolicy};
    use sha2::{Digest, Sha256};

    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_mode(0o644);
    header.set_size(u64::try_from(bytes.len())?);
    header.set_cksum();
    tar.append_data(&mut header, "release/payload", bytes)?;
    let archive_bytes = tar.into_inner()?;
    let identity = PackageIdentity {
        sha256: Sha256::digest(&archive_bytes).into(),
        compression: PackageCompression::Tar,
    };
    let policy = PackagePolicy {
        retain_original: true,
        ..PackagePolicy::normalized_archive(100, 1 << 20, 1 << 20, 1 << 20)?
    };
    let package = store.import_package(
        identity,
        ArchiveLength::Exact(u64::try_from(archive_bytes.len())?),
        policy,
        archive_bytes.as_slice(),
        PackageDecoder::InProcess,
    )?;
    let archive = BlobRef {
        id: ContentId::of(&archive_bytes),
        size: u64::try_from(archive_bytes.len())?,
    };
    Ok((package, archive))
}

#[test]
fn placement_package_discovery_is_fresh_across_retries() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let service = service(directory.path())?;
    let bytes = b"package payload".repeat(4096);
    let other = b"unrelated archive payload";
    let tree = input_tree(&[("payload", &bytes), ("other", other)])?;
    let id = tree.id()?;
    let mut request = request()?;
    request.root = ExecutionRoot {
        id,
        recipe: TreeRecipe::union(tree.root, [id]),
    };
    request.input_trees = BTreeSet::from([id]);
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::from([(id, tree)]),
    )?
    else {
        bail!("expected compilation");
    };
    let SchedulePreparation::Dispatch(first) =
        service.prepare_schedule(ticket, &request, test_peer(9), selection())?
    else {
        bail!("expected first placement");
    };
    let preparation = Arc::clone(first.placement_inputs());
    assert_eq!(
        run(service.placement_package_catalog(&preparation, &full_placement_blobs(&preparation)))
            .archives()
            .count(),
        0
    );
    drop(first);
    let (_package, archive) = import_fixture_package(&service.worker, &bytes)?;
    let (_other, other_archive) = import_fixture_package(&service.worker, other)?;
    let SchedulePreparation::Dispatch(retry) =
        service.prepare_schedule(ticket, &request, test_peer(9), selection())?
    else {
        bail!("expected retry");
    };
    assert!(Arc::ptr_eq(&preparation, retry.placement_inputs()));
    let missing = Arc::new(BTreeMap::from([(
        ContentId::of(&bytes),
        u64::try_from(bytes.len())?,
    )]));
    let selected = run(service.placement_package_catalog(retry.placement_inputs(), &missing));
    assert_eq!(
        selected
            .archives()
            .map(|offer| offer.blob.id)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([archive.id])
    );
    let all = run(service.placement_package_catalog(
        retry.placement_inputs(),
        &full_placement_blobs(&preparation),
    ));
    assert_eq!(
        all.archives()
            .map(|offer| offer.blob.id)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([archive.id, other_archive.id])
    );
    assert!(
        run(service
            .placement_package_catalog(retry.placement_inputs(), &Arc::new(BTreeMap::new()),))
        .is_empty()
    );
    assert_eq!(preparation_counts(&service), (1, 0));
    drop(retry);
    service.close(ticket, Publisher::Client)?;
    drop(service);
    Ok(())
}

#[test]
fn package_discovery_pins_only_the_receiver_selected_exact_archive_owner() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let service = service(directory.path())?;
    let bytes = b"package payload".repeat(4096);
    let (package, archive) = import_fixture_package(&service.worker, &bytes)?;
    let manifest = package.tree().manifest().clone();
    let id = manifest.id()?;
    let missing: Vec<_> = manifest
        .blobs()?
        .into_iter()
        .map(|(id, size)| BlobRef { id, size })
        .collect();
    let receiver = Publisher::Worker {
        peer: test_peer(2),
        job: 17,
    };
    let mut req = request()?;
    req.root = ExecutionRoot {
        id,
        recipe: TreeRecipe::union(manifest.root, [id]),
    };
    req.input_trees = BTreeSet::from([id]);
    let NativeAdmission::Compile { ticket: parent } = service.admit(
        None,
        req.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::from([(id, manifest)]),
    )?
    else {
        bail!("missing package receiver action");
    };
    service.schedule(parent, &req, test_peer(3), selection(), |_, _| {
        Ok(ScheduleReply::Assigned(WorkerAllocation {
            worker_name: Some("package receiver".into()),
            peer: test_peer(2),
            job: 17,
            routes: sccache_peer_identity::RouteSet::new("127.0.0.1:12345".parse()?, []),
            auth: "test".into(),
        }))
    })?;
    let ticket = service.open_tree(id, receiver, parent)?.ticket;
    let selected = ArchiveSelection {
        blob: archive,
        owner: test_peer(1),
    };
    verify_selected_package_pin(&service, ticket, receiver, selected, &missing)?;
    // The independently pinned archive survives eviction of the package root.
    drop(package);
    assert!(matches!(
        service.worker.evict_tree(id)?,
        Eviction::Removed { .. }
    ));
    service.worker.collect_garbage(16)?;
    assert!(service.worker.open_available_physical(archive)?.is_some());
    service.close(ticket, receiver)?;
    drop(service);
    Ok(())
}

fn verify_selected_package_pin(
    service: &TestService,
    ticket: Ticket,
    receiver: Publisher,
    selected: ArchiveSelection,
    missing: &[BlobRef],
) -> Result<()> {
    let archive = selected.blob;
    assert!(run(service.pin_packages(ticket, receiver, &[selected])).is_err());
    let discovered = run(service.discover_packages(ticket, receiver, missing))?;
    assert_eq!(
        discovered.owners.get(&archive.id),
        Some(&BTreeSet::from([test_peer(1)]))
    );
    assert_eq!(
        discovered
            .catalog
            .archives()
            .map(|offer| offer.blob)
            .collect::<Vec<_>>(),
        vec![archive]
    );
    assert!(discovered.routes.contains_key(&test_peer(1)));
    assert!(
        run(service.pin_packages(
            ticket,
            receiver,
            &[ArchiveSelection {
                owner: test_peer(3),
                ..selected
            }]
        ))
        .is_err()
    );
    assert!(
        run(service.pin_packages(
            ticket,
            receiver,
            &[ArchiveSelection {
                blob: BlobRef {
                    size: archive.size + 1,
                    ..archive
                },
                ..selected
            }]
        ))
        .is_err()
    );
    assert!(run(service.pin_packages(ticket, receiver, &[selected, selected])).is_err());
    assert!(
        run(service.pin_packages(
            ticket,
            Publisher::Worker {
                peer: test_peer(3),
                job: 17
            },
            &[selected]
        ))
        .is_err()
    );
    assert_eq!(
        run(service.pin_packages(ticket, receiver, &[selected]))?,
        vec![selected]
    );
    Ok(())
}

#[test]
fn worker_owned_tree_offer_keeps_metadata_and_scopes_action_fetch() -> Result<()> {
    use crate::{TreeEntry, TreePath};
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let blob = BlobRef {
        id: ContentId::of(b"tree data"),
        size: 9,
    };
    let metadata = TreeMetadata {
        mode: 0o755,
        modified: TreeTimestamp {
            seconds: 1,
            nanoseconds: 0,
        },
    };
    let manifest = TreeManifest {
        root: metadata,
        entries: BTreeMap::from([(
            TreePath::new(b"input".to_vec())?,
            TreeEntry::File { blob, metadata },
        )]),
    };
    let sender = test_peer(2);
    let offer = run(service.offer_remote_tree(
        service.reserve_remote_tree(sender)?,
        sender,
        manifest.clone(),
    ))?;
    assert_eq!(offer.worker, test_peer(1));
    assert_eq!(offer.missing, vec![blob]);
    assert!(run(service.commit_remote_tree(offer.ticket, sender)).is_err());
    assert!(run(service.renew_remote_tree(offer.ticket, test_peer(3))).is_err());
    assert!(run(service.close_remote_tree(offer.ticket, test_peer(3))).is_err());
    assert!(
        service
            .ingress
            .prepare_upload(offer.ticket, test_peer(3), blob, BlobEncoding::Raw)
            .is_err()
    );
    upload_encoded(&service.ingress, offer.ticket, sender, blob, b"tree data")?;
    let id = run(service.commit_remote_tree(offer.ticket, sender))?;
    assert!(service.worker.lookup_tree(id)?.is_some());
    assert_eq!(id, manifest.id()?);
    let again =
        run(service.offer_remote_tree(service.reserve_remote_tree(sender)?, sender, manifest))?;
    assert_eq!(again.missing, []);
    assert_eq!(run(service.commit_remote_tree(again.ticket, sender))?, id);
    assert!(run(service.renew_remote_tree(again.ticket, sender))?.valid_for > Duration::ZERO);

    let mut request = request()?;
    request.root = ExecutionRoot {
        id,
        recipe: TreeRecipe::union(metadata, [id]),
    };
    request.input_trees = BTreeSet::from([id]);
    let NativeAdmission::Compile { ticket } = service.admit_as(
        sender,
        None,
        request.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected native action");
    };
    let worker = delegate_input(&service, ticket, &request, sender, 42)?;
    run(service.close_remote_tree(offer.ticket, sender))?;
    run(service.close_remote_tree(again.ticket, sender))?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match service.worker.evict_tree(id)? {
            Eviction::Removed {
                unreferenced_logical_bytes: 9,
            } => break,
            Eviction::Pinned if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => anyhow::bail!("unexpected worker eviction result: {other:?}"),
        }
    }
    verify_worker_tree_fetch(&service, ticket, worker, sender, id, metadata, blob)?;
    assert!(matches!(
        service.admit(
            None,
            request,
            Publisher::Client,
            ActionMode::Reuse,
            BTreeMap::new()
        )?,
        NativeAdmission::Compile { .. }
    ));
    drop(service);
    Ok(())
}

fn verify_worker_tree_fetch(
    service: &TestService,
    ticket: Ticket,
    worker: Publisher,
    sender: crate::PeerId,
    id: crate::TreeId,
    metadata: TreeMetadata,
    blob: BlobRef,
) -> Result<()> {
    // The scheduler never owned these bytes. Worker eviction leaves only
    // the already admitted immutable metadata.
    service.worker.collect_garbage(16)?;
    assert!(service.worker.open_available_physical(blob)?.is_none());
    assert!(service.open_tree(id, worker, Ticket([0; 32])).is_err());
    let unrelated = service.worker.publish_tree(
        &TreeManifest {
            root: metadata,
            entries: BTreeMap::new(),
        },
        vec![],
    )?;
    assert!(service.open_tree(unrelated, worker, ticket).is_err());
    let Publisher::Worker { peer, job } = worker else {
        bail!("expected assigned worker")
    };
    for wrong in [Publisher::Client, Publisher::Worker { peer, job: job + 1 }] {
        assert!(service.open_tree(id, wrong, ticket).is_err());
        assert!(service.inputs_staged(ticket, wrong).is_err());
        assert!(run(service.incremental_predecessors(ticket, wrong)).is_err());
    }
    let read = service.open_tree(id, worker, ticket)?;
    let replay = service.sessions.open_tree(read.ticket, worker)?;
    assert_eq!(replay.ticket, read.ticket);
    assert_eq!(replay.manifest.id()?, id);
    service.abandon_tree_delivery(read.ticket, worker)?;
    assert_eq!(
        service
            .sessions
            .open_tree(read.ticket, worker)?
            .manifest
            .id()?,
        id
    );
    verify_package_plan_authorization(service, read.ticket, worker, blob)?;
    assert_eq!(
        service.authorize_blob_sources(read.ticket, worker, &[blob])?,
        vec![None]
    );
    assert!(
        service
            .authorize_blob_sources(read.ticket, Publisher::Client, &[blob])
            .is_err()
    );
    assert!(
        service
            .authorize_blob_sources(
                read.ticket,
                worker,
                &[BlobRef {
                    size: blob.size + 1,
                    ..blob
                }]
            )
            .is_err()
    );
    assert_eq!(
        service.poll_initial_input(ticket, sender)?,
        InputPoll::Waiting
    );
    service.request_inputs(read.ticket, worker, vec![blob])?;
    let InputPoll::Demand { input, offer } = service.poll_initial_input(ticket, sender)? else {
        bail!("missing routed input offer");
    };
    assert_eq!(input, InputDemand { tree: id, blob });
    assert_eq!(offer.worker, test_peer(1));
    upload_encoded(&service.ingress, offer.ticket, sender, blob, b"tree data")?;
    run(service.complete_input(ticket, sender, input, offer.ticket))?;
    let retention = NativeStore::blob_retention_manifest(blob)?.id()?;
    let lease = service
        .worker
        .lookup_tree(retention)?
        .context("missing worker input")?;
    assert_eq!(service.worker.evict_tree(retention)?, Eviction::Pinned);
    service.input_received(read.ticket, worker, blob)?;
    assert_eq!(
        service.poll_initial_input(ticket, sender)?,
        InputPoll::Waiting
    );
    service.close(read.ticket, worker)?;
    service.fail(ticket, worker)?;
    drop(lease);
    Ok(())
}

#[test]
fn expiry_releases_action_even_when_a_transfer_retains_the_session() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request()?,
        Publisher::Client,
        ActionMode::Reuse,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected compilation");
    };
    let held = service.get(ticket)?;
    NativeSessions::lock(&held)?.expires = Instant::now();
    assert_eq!(service.reap()?, 1);
    assert!(matches!(NativeSessions::lock(&held)?.phase, Phase::Failed));
    assert!(matches!(
        service.admit(
            None,
            request()?,
            Publisher::Client,
            ActionMode::Reuse,
            std::collections::BTreeMap::new()
        )?,
        NativeAdmission::Compile { .. }
    ));
    drop(service);
    Ok(())
}

#[test]
fn tree_result_contract_rejects_wrong_kinds_and_duplicate_logical_overflow() -> Result<()> {
    use crate::{OutputKind, TreeEntry, TreeManifest, TreeMetadata, TreePath, TreeTimestamp};
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let mut request = request()?;
    request
        .required_outputs
        .insert("obj".into(), OutputKind::Tree);
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request.clone(),
        worker,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected tree miss");
    };
    assert!(
        service
            .begin(ticket, worker, manifest(b"wrong kind"))
            .is_err()
    );
    let metadata = TreeMetadata {
        mode: 0o755,
        modified: TreeTimestamp {
            seconds: 0,
            nanoseconds: 0,
        },
    };
    let data = vec![42_u8; 600];
    let blob = BlobRef {
        id: ContentId::of(&data),
        size: data.len() as u64,
    };
    let tree = TreeManifest {
        root: metadata,
        entries: BTreeMap::from([
            (
                TreePath::new(b"one".to_vec())?,
                TreeEntry::File { blob, metadata },
            ),
            (
                TreePath::new(b"two".to_vec())?,
                TreeEntry::File { blob, metadata },
            ),
        ]),
    };
    let mut result = ResultManifest {
        exit_code: 0,
        outputs: BTreeMap::from([("obj".into(), Artifact::Tree(tree))]),
        stdout: None,
        stderr: None,
    };
    assert_eq!(result.blobs()?.len(), 1);
    assert_eq!(result.logical_bytes()?, 1200);
    assert!(service.begin(ticket, worker, result.clone()).is_err());
    let Artifact::Tree(tree) = result.outputs.get_mut("obj").context("missing tree")? else {
        bail!("expected tree");
    };
    tree.entries.remove(&TreePath::new(b"two".to_vec())?);
    service.begin(ticket, worker, result.clone())?;
    service.publish_worker(ticket, &result, &[(blob, data.as_slice())])?;
    assert_eq!(service.commit(ticket, worker)?, result);
    service.close(ticket, Publisher::Client)?;
    let NativeAdmission::Hit {
        ticket, manifest, ..
    } = service.admit(
        None,
        request,
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected tree hit");
    };
    assert_eq!(manifest, result);
    let mut restored = Vec::new();
    decoded_download(&service, ticket, Publisher::Client, blob.id)?.read_to_end(&mut restored)?;
    assert_eq!(restored, data);
    drop(service);
    Ok(())
}

#[test]
fn original_package_slots_deduplicate_identities_and_bound_parallel_imports() -> Result<()> {
    use crate::PackageCompression;
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let identity = |byte| PackageIdentity {
        sha256: [byte; 32],
        compression: PackageCompression::Xz,
    };
    let first = service.worker.package_slot(identity(1), 2)?;
    assert!(service.worker.package_slot(identity(1), 2).is_err());
    let second = service.worker.package_slot(identity(2), 2)?;
    assert!(service.worker.package_slot(identity(3), 2).is_err());
    drop(first);
    let third = service.worker.package_slot(identity(3), 2)?;
    assert!(service.worker.package_slot(identity(1), 2).is_err());
    drop((second, third));
    assert!(service.worker.package_slot(identity(1), 2).is_ok());
    drop(service);
    Ok(())
}

#[cfg(feature = "async-io")]
#[tokio::test]
async fn package_upload_reservations_release_on_drop_and_invalid_input() -> Result<()> {
    use crate::{ArchiveLength, PackageCompression, PackageImportLimits, PackagePreparation};
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let limits = PackageImportLimits {
        retain_original: false,
        max_concurrent_imports: 4,
        max_archive_bytes: 1024,
        max_entries: 8,
        max_expanded_bytes: 1024,
        max_tar_bytes: 4096,
        max_metadata_bytes: 4096,
        decoder_memory_bytes: 1 << 20,
        decoder_timeout_secs: 5,
    };
    let bytes = b"original archive bytes";
    let identity = PackageIdentity {
        sha256: Sha256::digest(bytes).into(),
        compression: PackageCompression::Tar,
    };
    let length = ArchiveLength::Exact(bytes.len() as u64);
    let prepare = |identity| -> Result<_> {
        match service
            .worker
            .prepare_package(identity, length, limits, || Ok(()))?
        {
            PackagePreparation::Import(upload) => Ok(upload),
            PackagePreparation::Cached(_) => bail!("unexpected cached package"),
        }
    };
    let mut uploads = Vec::new();
    for byte in 0..4 {
        uploads.push(prepare(PackageIdentity {
            sha256: [byte; 32],
            ..identity
        })?);
    }
    assert!(
        prepare(identity)
            .err()
            .context("shared upload capacity exceeded")?
            .is::<NativeServiceBusy>()
    );
    drop(uploads);
    let upload = prepare(identity)?;
    assert!(
        prepare(identity)
            .err()
            .context("duplicate package admitted")?
            .is::<NativeServiceBusy>()
    );
    let (upload, _) = upload.append(bytes[..5].to_vec()).await?;
    assert!(upload.seal().await.is_err());
    let upload = prepare(identity)?;
    assert!(upload.append(vec![0; bytes.len() + 1]).await.is_err());
    let upload = prepare(identity)?;
    let (upload, _) = upload.append(vec![0; bytes.len()]).await?;
    assert!(upload.seal().await.is_err());
    let upload = prepare(identity)?;
    let (upload, _) = upload.append(bytes.to_vec()).await?;
    let upload = upload.seal().await?;
    drop(upload);
    assert_eq!(
        std::fs::read_dir(service.worker.root().join("staging"))?.count(),
        0
    );
    assert!(
        service
            .worker
            .lookup_package(identity, limits.policy()?)?
            .is_none()
    );
    drop(service);
    Ok(())
}

#[test]
fn refresh_keeps_previous_result_until_success_and_preserves_readers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let client = Publisher::Client;
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let NativeAdmission::Compile { ticket: first } = service.admit(
        None,
        request()?,
        worker,
        ActionMode::Reuse,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected initial compilation");
    };
    let old = manifest(b"old");
    let old_blob = old.outputs["obj"].test_file_blob();
    service.begin(first, worker, old.clone())?;
    service.publish_worker(first, &old, &[(old_blob, b"old")])?;
    service.commit(first, worker)?;

    let NativeAdmission::Compile { ticket: failed } = service.admit(
        None,
        request()?,
        worker,
        ActionMode::Refresh,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected refresh");
    };
    assert!(matches!(
        service.admit(
            None,
            request()?,
            client,
            ActionMode::Refresh,
            std::collections::BTreeMap::new()
        )?,
        NativeAdmission::InFlight { producer: None, .. }
    ));
    let NativeAdmission::Hit {
        ticket: reader,
        manifest: current,
        ..
    } = service.admit(
        None,
        request()?,
        client,
        ActionMode::Reuse,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected old hit during refresh");
    };
    assert_eq!(current, old);
    service.fail(failed, worker)?;
    service.close(failed, client)?;

    let NativeAdmission::Compile { ticket: next } = service.admit(
        None,
        request()?,
        worker,
        ActionMode::Refresh,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected another refresh");
    };
    let new = manifest(b"new");
    let new_blob = new.outputs["obj"].test_file_blob();
    service.begin(next, worker, new.clone())?;
    assert_eq!(service.status(reader)?, NativeStatus::Ready(old));
    service.publish_worker(next, &new, &[(new_blob, b"new")])?;
    assert_eq!(service.commit(next, worker)?, new);
    let NativeAdmission::Hit {
        ticket: latest,
        manifest: current,
        ..
    } = service.admit(
        None,
        request()?,
        client,
        ActionMode::Reuse,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected refreshed hit");
    };
    assert_eq!(current, new);
    verify_refresh_accounting(&service)?;
    let mut bytes = Vec::new();
    decoded_download(&service, reader, client, old_blob.id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"old");
    service.close(first, client)?;
    service.close(reader, client)?;
    service.close(next, client)?;
    service.close(latest, client)?;
    drop(service);
    Ok(())
}

fn verify_refresh_accounting(service: &TestService) -> Result<()> {
    let counts = service.admission_stats();
    assert_eq!(counts.hits, 2);
    assert_eq!(counts.misses, 1);
    assert_eq!(counts.refreshes, 2);
    assert_eq!(counts.in_flight, 1);
    assert_eq!(counts.errors, 0);
    assert_eq!(service.results().stats()?.entries, 1);
    assert_eq!(service.worker.collect_garbage(8)?.blobs, 0);
    Ok(())
}

fn delegate_input(
    service: &NativeSessions,
    ticket: Ticket,
    request: &ActionRequest,
    sender: crate::PeerId,
    job: u64,
) -> Result<Publisher> {
    delegate_input_on(service, ticket, request, sender, test_peer(1), job)
}

fn delegate_input_on(
    service: &NativeSessions,
    ticket: Ticket,
    request: &ActionRequest,
    sender: crate::PeerId,
    peer: crate::PeerId,
    job: u64,
) -> Result<Publisher> {
    let allocation = WorkerAllocation {
        worker_name: Some("fixture-worker".into()),
        peer,
        job,
        routes: sccache_peer_identity::RouteSet::new("127.0.0.1:12345".parse()?, []),
        auth: "test".into(),
    };
    service.schedule(ticket, request, sender, selection(), |_, _| {
        Ok(ScheduleReply::Assigned(allocation))
    })?;
    Ok(Publisher::Worker { peer, job })
}

fn await_shared_input_handoff(
    service: &NativeSessions,
    (b, sender_b): (Ticket, crate::PeerId),
    release: impl FnOnce() -> Result<()> + Send,
) -> Result<InputPoll> {
    run(async {
        let waiting = service.wait_input(InputWatch::new(b), sender_b);
        tokio::pin!(waiting);
        tokio::select! {
            result = &mut waiting => bail!("claimed input unexpectedly available: {result:?}"),
            () = tokio::task::yield_now() => {}
        }
        release()?;
        tokio::time::timeout(Duration::from_secs(2), waiting).await?
    })
}

fn replace_expired_origin_offer(
    service: &TestService,
    ticket: Ticket,
    sender: crate::PeerId,
    input: InputDemand,
    offer: &crate::wire::RoutedTreeOffer,
    bytes: &[u8],
) -> Result<crate::wire::RoutedTreeOffer> {
    let blob = input.blob;
    // Lose the worker reservation while the scheduler still owns the
    // old claim. Observation must never recreate that remote identity.
    service.ingress.release(offer.ticket)?;
    let error = upload_encoded(&service.ingress, offer.ticket, sender, blob, bytes)
        .expect_err("retired offer cannot upload");
    assert_eq!(
        error.downcast_ref::<NativeLeaseRejected>(),
        Some(&NativeLeaseRejected::Expired)
    );
    let InputPoll::Demand {
        input: replacement_demand,
        offer: replacement,
    } = service.poll_initial_input(ticket, sender)?
    else {
        bail!("missing replacement offer")
    };
    assert_eq!(replacement_demand, input);
    assert_ne!(replacement.ticket, offer.ticket);
    assert_eq!(replacement.missing, [blob]);
    for error in [
        run(service.complete_input(ticket, sender, input, offer.ticket))
            .expect_err("old commit cannot use replacement"),
        run(service.renew_input(ticket, sender, input, offer.ticket))
            .expect_err("old renewal cannot use replacement"),
    ] {
        assert_eq!(
            error.downcast_ref::<NativeLeaseRejected>(),
            Some(&NativeLeaseRejected::Expired)
        );
    }
    Ok(*replacement)
}

#[test]
fn routed_origin_inputs_share_a_receiving_worker_and_replay_staged_bytes() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let service = service(directory.path())?;
    let bytes = b"shared content";
    let blob = BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    };
    let tree = NativeStore::blob_retention_manifest(blob)?;
    let id = tree.id()?;
    let mut first = request()?;
    first.root = ExecutionRoot {
        id,
        recipe: TreeRecipe::union(tree.root, [id]),
    };
    first.input_trees = BTreeSet::from([id]);
    let mut second = first.clone();
    second
        .fingerprint
        .components
        .insert("second".into(), ContentId::of(b"second"));
    let sender_a = test_peer(2);
    let sender_b = test_peer(3);
    let NativeAdmission::Compile { ticket: a } = service.admit_as(
        sender_a,
        None,
        first.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::from([(id, tree)]),
    )?
    else {
        bail!("first admission failed")
    };
    let NativeAdmission::Compile { ticket: b } = service.admit_as(
        sender_b,
        None,
        second.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("second admission failed")
    };
    let worker_a = delegate_input(&service, a, &first, sender_a, 1)?;
    let worker_b = delegate_input(&service, b, &second, sender_b, 2)?;
    let ta = service.open_tree(id, worker_a, a)?.ticket;
    let tb = service.open_tree(id, worker_b, b)?.ticket;
    assert!(service.request_inputs(ta, worker_b, vec![blob]).is_err());
    service.request_inputs(ta, worker_a, vec![blob])?;
    service.request_inputs(tb, worker_b, vec![blob])?;
    let InputPoll::Demand { input, offer } = service.poll_initial_input(a, sender_a)? else {
        bail!("missing first offer")
    };
    assert_eq!(input, InputDemand { tree: id, blob });
    assert_eq!(service.poll_initial_input(b, sender_b)?, InputPoll::Waiting);
    assert!(service.poll_initial_input(a, sender_b).is_err());
    assert!(run(service.complete_input(a, sender_a, input, Ticket([0; 32]))).is_err());
    assert!(run(service.renew_input(a, sender_a, input, offer.ticket))?.valid_for > Duration::ZERO);
    assert!(upload_encoded(&service.ingress, offer.ticket, sender_b, blob, bytes).is_err());
    assert!(
        upload_encoded(
            &service.ingress,
            offer.ticket,
            sender_a,
            blob,
            b"wrong content!"
        )
        .is_err()
    );
    let next = await_shared_input_handoff(&service, (b, sender_b), || {
        service.input_unavailable(a, sender_a, input)
    })?;
    let InputPoll::Demand { input, offer } = next else {
        bail!("missing second origin")
    };
    let offer = replace_expired_origin_offer(&service, b, sender_b, input, &offer, bytes)?;
    upload_encoded(&service.ingress, offer.ticket, sender_b, blob, bytes)?;
    let InputPoll::Demand { offer: replay, .. } = service.poll_initial_input(b, sender_b)? else {
        bail!("missing replay")
    };
    assert_eq!(replay.ticket, offer.ticket);
    assert_eq!(replay.missing, []);
    run(service.complete_input(b, sender_b, input, replay.ticket))?;
    run(service.complete_input(b, sender_b, input, replay.ticket))?;
    let lease = service
        .worker
        .lookup_tree(id)?
        .context("missing worker content")?;
    assert_eq!(service.worker.evict_tree(id)?, Eviction::Pinned);
    service.input_received(tb, worker_b, blob)?;
    service.input_received(ta, worker_a, blob)?;
    assert_eq!(service.poll_initial_input(b, sender_b)?, InputPoll::Waiting);
    drop(lease);
    service.close(ta, worker_a)?;
    service.close(tb, worker_b)?;
    service.fail(a, worker_a)?;
    service.fail(b, worker_b)?;
    drop(service);
    Ok(())
}

fn admit_backfill(
    service: &TestService,
    sender: crate::PeerId,
    receiver: crate::PeerId,
    job: u64,
    trees: &[TreeManifest],
) -> Result<(Ticket, Publisher)> {
    let declared = trees
        .iter()
        .map(|tree| Ok((tree.id()?, tree)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    let recipe = TreeRecipe::union(trees[0].root, declared.keys().copied());
    let mut req = request()?;
    req.root = ExecutionRoot {
        id: recipe.compose(&declared)?.id()?,
        recipe,
    };
    req.input_trees = declared.keys().copied().collect();
    req.fingerprint
        .components
        .insert("backfill fixture".into(), ContentId::of(&job.to_le_bytes()));
    let NativeAdmission::Compile { ticket } = service.admit_as(
        sender,
        None,
        req.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        declared
            .into_iter()
            .map(|(id, tree)| (id, tree.clone()))
            .collect(),
    )?
    else {
        bail!("missing backfill action");
    };
    let worker = delegate_input_on(service, ticket, &req, sender, receiver, job)?;
    Ok((ticket, worker))
}

fn transfer_cold_input(
    service: &TestService,
    origin: &BackfillOrigin,
    input: InputDemand,
    offer: &crate::wire::RoutedTreeOffer,
    bytes: &[u8],
    receivers: &[BackfillOrigin],
) -> Result<()> {
    assert_eq!(offer.missing, [input.blob]);
    upload_encoded(
        &service.ingress,
        offer.ticket,
        origin.sender,
        input.blob,
        bytes,
    )?;
    run(service.complete_input(origin.ticket, origin.sender, input, offer.ticket))?;
    let pin = service
        .worker
        .lookup_tree(NativeStore::blob_retention_manifest(input.blob)?.id()?)?
        .context("cold content not pinned")?;
    for receiver in receivers {
        service.input_received(receiver.read, receiver.worker, input.blob)?;
    }
    drop(pin);
    Ok(())
}

fn cold_backfill_measurement(count: usize, origin_count: usize) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service_with_limits(
        dir.path(),
        1024 * 1024,
        SessionLimits {
            max_tree_blobs: count.max(1),
            ..test_session_limits()
        },
    )?;
    let files = (0..count)
        .map(|i| (format!("source-{i}"), i.to_le_bytes()))
        .collect::<Vec<_>>();
    let parts = files
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect::<Vec<_>>();
    let tree = input_tree(&parts)?;
    let id = tree.id()?;
    let contents = files
        .iter()
        .map(|(_, bytes)| (ContentId::of(bytes), bytes))
        .collect::<BTreeMap<_, _>>();
    let missing = contents
        .keys()
        .map(|&id| BlobRef {
            id,
            size: size_of::<usize>() as u64,
        })
        .collect::<Vec<_>>();
    let start = Instant::now();
    let origins = (0..origin_count)
        .map(|i| {
            register_backfill(
                &service,
                test_peer(u8::try_from(i + 2)?),
                test_peer(1),
                u64::try_from(i + 1)?,
                std::slice::from_ref(&tree),
                (id, missing.clone()),
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let mut observed = BTreeSet::new();
    let mut selection_elapsed = Duration::ZERO;
    while observed.len() < count {
        // Keep several distinct claims alive at once. In particular a
        // competing origin must skip an already owned shared flight.
        let mut batch = Vec::new();
        for origin in origins.iter().take(count - observed.len()) {
            let start = Instant::now();
            let (input, offer) = origin.wait(&service)?;
            selection_elapsed += start.elapsed();
            assert_eq!(input.tree, id);
            assert!(observed.insert(input.blob.id), "duplicate cold demand");
            batch.push((origin, input, offer));
        }
        for (origin, input, offer) in batch {
            transfer_cold_input(
                &service,
                origin,
                input,
                &offer,
                contents[&input.blob.id],
                &origins,
            )?;
        }
    }
    assert_eq!(observed.len(), count);
    for origin in &origins {
        origin.finish(&service)?;
    }
    let stats = service.backfills.counts()?;
    let elapsed = start.elapsed();
    drop(service);
    assert_backfill_scaling(&stats, count, origin_count);
    eprintln!(
        "cold input backfill: {count} blobs, {origin_count} origins, {} inspections, {} index updates, {} registry acquisitions, {} subscriptions, selection {:?}, offer observation {selection_elapsed:?}, full transfer {elapsed:?}",
        stats.inspections, stats.index_updates, stats.locks, stats.subscriptions, stats.selection
    );
    Ok(())
}

fn assert_backfill_scaling(stats: &backfill::BackfillCounts, count: usize, origin_count: usize) {
    assert_eq!(
        stats.active_flights, 0,
        "staging must reclaim flight metadata"
    );
    // Resource bounds are independent of the number of unserved blobs.
    let memberships = count * origin_count;
    assert!(
        stats.inspections <= 2 * memberships,
        "{} inspections for {memberships} demands",
        stats.inspections
    );
    assert!(
        stats.index_updates <= 5 * memberships,
        "{} index updates for {memberships} demands",
        stats.index_updates
    );
    assert!(
        stats.locks <= 10 * memberships + 10,
        "{} registry acquisitions for {memberships} demands",
        stats.locks
    );
    assert!(
        stats.subscriptions <= count + origin_count,
        "{} subscriptions for {count} blobs",
        stats.subscriptions
    );
    assert_eq!(
        stats.wait_cycles, 0,
        "independently ready inputs must not wait"
    );
}

#[test]
fn cold_backfill_scheduler_work_scales_with_transferred_blobs() -> Result<()> {
    for count in [0, 1, 32, 128, 512] {
        cold_backfill_measurement(count, 1)?;
    }
    cold_backfill_measurement(512, 2)
}

#[test]
fn backfill_alternate_sources_cancellation_and_receivers_are_independent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let bytes = b"same input on different receivers";
    let blob = BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    };
    let first = input_tree(&[("a", bytes)])?;
    let alternate = input_tree(&[("b", bytes)])?;
    let (first_id, alternate_id) = (first.id()?, alternate.id()?);
    let sender_a = test_peer(2);
    let sender_b = test_peer(3);
    let sender_c = test_peer(4);
    let other = test_peer(5);
    let other_store = NativeStore::open(&dir.path().join("other-worker"))?;
    let other_ingress = ingress_service(other_store.clone())?;
    service
        .transport
        .other_workers
        .lock()
        .map_err(|_| anyhow!("test routes poisoned"))?
        .insert(other, Arc::clone(&other_ingress));

    let trees = [first, alternate];
    let register = |sender, receiver, job| {
        register_backfill(
            &service,
            sender,
            receiver,
            job,
            &trees,
            (first_id, vec![blob]),
        )
    };
    let a = register(sender_a, test_peer(1), 1)?;
    let b = register(sender_b, test_peer(1), 2)?;
    let c = register(sender_c, other, 3)?;
    let (input, original) = a.wait(&service)?;
    assert_eq!(input.tree, first_id);
    assert_eq!(
        service.poll_initial_input(b.ticket, b.sender)?,
        InputPoll::Waiting
    );
    let (other_input, other_offer) = c.wait(&service)?;
    assert_eq!(other_input.blob, blob);
    assert_eq!(other_offer.worker, other);

    service.input_unavailable(a.ticket, a.sender, input)?;
    let (alternate_input, replacement) = a.wait(&service)?;
    assert_eq!(alternate_input.tree, alternate_id);
    assert_ne!(replacement.ticket, original.ticket);
    service.input_unavailable(a.ticket, a.sender, input)?;
    let (replay_input, replay) = a.poll(&service)?;
    assert_eq!(replay_input, alternate_input);
    assert_eq!(replay.ticket, replacement.ticket);

    let (next, next_offer) = require_input_offer(await_shared_input_handoff(
        &service,
        (b.ticket, b.sender),
        || service.fail(a.ticket, a.worker),
    )?)?;
    assert_eq!(next.tree, first_id);
    assert_ne!(next_offer.ticket, replacement.ticket);
    run(service.complete_input(a.ticket, a.sender, alternate_input, replacement.ticket))?;
    transfer_cold_input(
        &service,
        &b,
        next,
        &next_offer,
        bytes,
        std::slice::from_ref(&b),
    )?;
    b.finish(&service)?;

    let (other_replay_input, other_replay) = c.poll(&service)?;
    assert_eq!(other_replay_input, other_input);
    assert_eq!(other_replay.ticket, other_offer.ticket);
    upload_encoded(&other_ingress, other_offer.ticket, c.sender, blob, bytes)?;
    run(service.complete_input(c.ticket, c.sender, other_input, other_offer.ticket))?;
    let pin = other_store
        .lookup_tree(NativeStore::blob_retention_manifest(blob)?.id()?)?
        .context("missing other receiver content")?;
    service.input_received(c.read, c.worker, blob)?;
    drop(pin);
    c.finish(&service)?;
    assert_eq!(service.backfills.counts()?.active_flights, 0);
    drop(service);
    Ok(())
}

struct BackfillOrigin {
    ticket: Ticket,
    worker: Publisher,
    sender: crate::PeerId,
    read: Ticket,
}

impl BackfillOrigin {
    fn wait(
        &self,
        service: &TestService,
    ) -> Result<(InputDemand, Box<crate::wire::RoutedTreeOffer>)> {
        require_input_offer(run(async {
            tokio::time::timeout(
                Duration::from_secs(10),
                service.wait_input(InputWatch::new(self.ticket), self.sender),
            )
            .await?
        })?)
    }

    fn poll(
        &self,
        service: &TestService,
    ) -> Result<(InputDemand, Box<crate::wire::RoutedTreeOffer>)> {
        require_input_offer(service.poll_initial_input(self.ticket, self.sender)?)
    }

    fn finish(&self, service: &TestService) -> Result<()> {
        assert!(service.inputs_staged(self.ticket, self.worker)?);
        assert_eq!(
            run(service.wait_input(InputWatch::new(self.ticket), self.sender))?,
            InputPoll::Complete
        );
        service.fail(self.ticket, self.worker)
    }
}

fn require_input_offer(
    poll: InputPoll,
) -> Result<(InputDemand, Box<crate::wire::RoutedTreeOffer>)> {
    let InputPoll::Demand { input, offer } = poll else {
        bail!("expected an available input offer, got {poll:?}");
    };
    Ok((input, offer))
}

fn register_backfill(
    service: &TestService,
    sender: crate::PeerId,
    receiver: crate::PeerId,
    job: u64,
    trees: &[TreeManifest],
    (tree, missing): (TreeId, Vec<BlobRef>),
) -> Result<BackfillOrigin> {
    let (ticket, worker) = admit_backfill(service, sender, receiver, job, trees)?;
    let read = service.open_tree(tree, worker, ticket)?.ticket;
    service.request_inputs(read, worker, missing)?;
    Ok(BackfillOrigin {
        ticket,
        worker,
        sender,
        read,
    })
}

fn paired_backfill(
    service: &TestService,
    bytes: &[u8],
) -> Result<(BlobRef, BackfillOrigin, BackfillOrigin)> {
    let blob = BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    };
    let tree = input_tree(&[("source", bytes)])?;
    let id = tree.id()?;
    let trees = [tree];
    let register = |sender, job| {
        register_backfill(
            service,
            test_peer(sender),
            test_peer(1),
            job,
            &trees,
            (id, vec![blob]),
        )
    };
    Ok((blob, register(2, 1)?, register(3, 2)?))
}

#[test]
fn backfill_wait_hands_off_expired_claim_without_periodic_reap() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let lifetime = Duration::from_secs(2);
    let service = service_with_limits(
        dir.path(),
        1024 * 1024,
        SessionLimits {
            idle_timeout: lifetime,
            ..test_session_limits()
        },
    )?;
    let (_, first, second) = paired_backfill(&service, b"expiry")?;
    let (input, offer) = first.wait(&service)?;
    let result = run(async {
        tokio::time::sleep(lifetime / 2).await;
        // Keep the action alive, not its abandoned content claim.
        service.renew(first.ticket, first.worker)?;
        tokio::time::timeout(
            lifetime,
            service.wait_input(InputWatch::new(second.ticket), second.sender),
        )
        .await?
    })?;
    let (transferred, replacement) = require_input_offer(result)?;
    assert_eq!(transferred, input);
    assert_ne!(replacement.ticket, offer.ticket);
    let error = run(service.complete_input(first.ticket, first.sender, input, offer.ticket))
        .expect_err("expired claim accepted delayed commit");
    assert_eq!(
        error.downcast_ref::<NativeLeaseRejected>(),
        Some(&NativeLeaseRejected::Expired)
    );
    service.fail(first.ticket, first.worker)?;
    service.fail(second.ticket, second.worker)?;
    assert_eq!(service.backfills.counts()?.active_flights, 0);
    drop(service);
    Ok(())
}

fn pin_received_input(
    service: &TestService,
    root: &std::path::Path,
    bytes: &[u8],
) -> Result<crate::TreeLease> {
    std::fs::create_dir(root)?;
    std::fs::write(root.join("source"), bytes)?;
    service.worker.capture_tree(root)
}

#[test]
fn backfill_delayed_offer_cannot_revive_concurrently_received_content() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let bytes = b"receiver acquired content while waiting for origin";
    let (blob, first, second) = paired_backfill(&service, bytes)?;

    // A different receiver-side acquisition has populated the content.
    let pin = pin_received_input(&service, &dir.path().join("received"), bytes)?;
    let pause = Arc::new(InputOfferPause::default());
    *service
        .transport
        .paused_input_offer
        .lock()
        .map_err(|_| anyhow!("test routes poisoned"))? = Some(Arc::clone(&pause));
    run(async {
        let response = service.poll_input(InputWatch::new(first.ticket), first.sender);
        tokio::pin!(response);
        tokio::select! {
            result = &mut response => bail!("input offer was not delayed: {result:?}"),
            () = pause.offered.notified() => {}
        }
        // Both receiver actions can independently pin the same bytes while
        // the scheduler's earlier worker RPC has not yet returned.
        std::thread::scope(|scope| {
            let first = scope.spawn(|| service.input_received(first.read, first.worker, blob));
            service.input_received(second.read, second.worker, blob)?;
            first
                .join()
                .map_err(|_| anyhow!("receipt worker panicked"))?
        })?;
        pause.resume.notify_one();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), response).await??,
            InputPoll::Waiting
        );
        assert_eq!(
            service
                .poll_input(InputWatch::new(first.ticket), first.sender)
                .await?,
            InputPoll::Waiting
        );
        assert_eq!(
            service
                .poll_input(InputWatch::new(second.ticket), second.sender)
                .await?,
            InputPoll::Waiting
        );
        Ok::<_, anyhow::Error>(())
    })?;
    service.input_received(first.read, first.worker, blob)?;
    first.finish(&service)?;
    second.finish(&service)?;
    assert_eq!(service.backfills.counts()?.active_flights, 0);
    drop(pin);
    drop(service);
    Ok(())
}

#[test]
fn backfill_receipt_before_claim_suppresses_other_origin() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let bytes = b"receiver already has the requested content";
    let (blob, first, second) = paired_backfill(&service, bytes)?;
    let pin = pin_received_input(&service, &dir.path().join("received"), bytes)?;
    service.input_received(first.read, first.worker, blob)?;
    for origin in [first, second] {
        assert_eq!(
            service.poll_initial_input(origin.ticket, origin.sender)?,
            InputPoll::Waiting
        );
        service.input_received(origin.read, origin.worker, blob)?;
        origin.finish(&service)?;
    }
    assert_eq!(service.backfills.counts()?.active_flights, 0);
    drop(pin);
    drop(service);
    Ok(())
}

#[test]
fn backfill_keeps_current_claim_when_an_earlier_demand_arrives() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let tree = input_tree(&[("a", b"first content"), ("b", b"second content")])?;
    let id = tree.id()?;
    let blobs = tree
        .blobs()?
        .into_iter()
        .map(|(id, size)| BlobRef { id, size })
        .collect::<Vec<_>>();
    let [earlier, later] = blobs.as_slice() else {
        bail!("fixture requires two blobs");
    };
    let origin = register_backfill(
        &service,
        test_peer(2),
        test_peer(1),
        1,
        &[tree],
        (id, vec![*later]),
    )?;
    let (input, offer) = origin.wait(&service)?;
    assert_eq!(input.blob, *later);
    service.request_inputs(origin.read, origin.worker, vec![*earlier])?;
    let (replay, replay_offer) = origin.poll(&service)?;
    assert_eq!(replay, input);
    assert_eq!(replay_offer.ticket, offer.ticket);
    service.input_unavailable(origin.ticket, origin.sender, input)?;
    let (next, _) = origin.poll(&service)?;
    assert_eq!(next.blob, *earlier);
    service.fail(origin.ticket, origin.worker)?;
    assert_eq!(service.backfills.counts()?.active_flights, 0);
    drop(service);
    Ok(())
}

#[test]
fn lost_worker_result_requires_new_remote_compile_without_scheduler_restore() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let req = request()?;
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        req.clone(),
        worker,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected compile")
    };
    let output = manifest(b"object");
    let blob = output.outputs["obj"].test_file_blob();
    service.publish_worker(ticket, &output, &[(blob, b"object")])?;
    service.begin(ticket, worker, output)?;
    service.commit(ticket, worker)?;
    service.close(ticket, Publisher::Client)?;
    service.worker.evict(req.action_fingerprint()?.key()?)?;
    let start = Instant::now();
    loop {
        service.worker.collect_garbage(32)?;
        if service.worker.open_available_physical(blob)?.is_none() {
            break;
        }
        ensure!(
            start.elapsed() < Duration::from_secs(5),
            "worker release did not complete"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        req,
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("lost owner must compile remotely")
    };
    assert_eq!(service.results().stats()?.entries, 1);
    service.close(ticket, Publisher::Client)?;
    drop(service);
    Ok(())
}

fn test_peer(value: u8) -> crate::PeerId {
    crate::PeerId::from_digest([value; 32])
}

#[tokio::test]
async fn cancelled_reservation_rejects_late_admission_and_wrong_owner() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let owner = test_peer(3);
    let slot = service.open_admission(owner)?;
    assert_eq!(
        service
            .cancel_admission(slot, test_peer(4))
            .unwrap_err()
            .downcast_ref::<NativeLeaseRejected>(),
        Some(&NativeLeaseRejected::Unauthorized)
    );
    service.cancel_admission(slot, owner)?;
    service.cancel_admission(slot, owner)?;
    let error = service
        .sessions
        .admit(
            slot,
            owner,
            None,
            request()?,
            ActionMode::Reuse.into(),
            BTreeMap::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<NativeLeaseRejected>(),
        Some(&NativeLeaseRejected::Expired)
    );
    assert_eq!(
        service
            .telemetry()?
            .tickets
            .context("ticket snapshot")?
            .registered,
        0
    );
    drop(service);
    Ok(())
}

#[tokio::test]
async fn ignored_admission_receipt_is_released_by_known_ticket() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let owner = test_peer(3);
    let slot = service.open_admission(owner)?;
    let reply = service
        .sessions
        .admit(
            slot,
            owner,
            None,
            request()?,
            ActionMode::Reuse.into(),
            BTreeMap::new(),
        )
        .await?;
    assert_eq!(reply.reply(), &NativeAdmission::Compile { ticket: slot });
    // The transport can lose that reply; the caller already knows slot.
    drop(reply);
    service.cancel_admission(slot, owner)?;
    let next = service.open_admission(owner)?;
    let reply = service
        .sessions
        .admit(
            next,
            owner,
            None,
            request()?,
            ActionMode::Reuse.into(),
            BTreeMap::new(),
        )
        .await?;
    assert_eq!(reply.reply(), &NativeAdmission::Compile { ticket: next });
    service.cancel_admission(next, owner)?;
    drop(service);
    Ok(())
}

#[tokio::test]
async fn unused_and_expired_admission_reservations_release_capacity() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let owner = test_peer(3);
    let slots = (0..service.limits.max_sessions)
        .map(|_| service.open_admission(owner))
        .collect::<Result<Vec<_>>>()?;
    assert!(
        service
            .open_admission(owner)
            .unwrap_err()
            .is::<NativeServiceBusy>()
    );
    for slot in &slots {
        NativeSessions::lock(&service.get(*slot)?)?.expires = Instant::now();
    }
    assert_eq!(service.reap()?, slots.len());
    let fresh = service.open_admission(owner)?;
    let error = service
        .sessions
        .admit(
            slots[0],
            owner,
            None,
            request()?,
            ActionMode::Reuse.into(),
            BTreeMap::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<NativeLeaseRejected>(),
        Some(&NativeLeaseRejected::Expired)
    );
    service.cancel_admission(fresh, owner)?;
    drop(service);
    Ok(())
}

#[tokio::test]
async fn admission_waiters_cannot_starve_active_session_capacity() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let owner = test_peer(3);
    let waiting = (0..service.limits.max_sessions)
        .map(|_| service.open_admission(owner))
        .collect::<Result<Vec<_>>>()?;
    let active = (0..service.limits.max_sessions)
        .map(|_| service.register(Kind::Action, Publisher::Client, Phase::Failed, None, None))
        .collect::<Result<Vec<_>>>()?;
    let reserved = waiting[0];
    let request = request()?;
    let busy = service
        .sessions
        .admit(
            reserved,
            owner,
            None,
            request.clone(),
            ActionMode::Reuse.into(),
            BTreeMap::new(),
        )
        .await
        .unwrap_err();
    assert!(busy.is::<NativeServiceBusy>());
    // Keep an old Arc alive: closing must release capacity immediately.
    let old = service.get(active[0])?;
    service.close(active[0], Publisher::Client)?;
    let admitted = service
        .sessions
        .admit(
            reserved,
            owner,
            None,
            request,
            ActionMode::Reuse.into(),
            BTreeMap::new(),
        )
        .await?;
    assert_eq!(
        admitted.reply(),
        &NativeAdmission::Compile { ticket: reserved }
    );
    assert!(service.open_admission(owner).is_ok());
    drop(old);
    drop(service);
    Ok(())
}

// Real admissions, scheduler assignments, worker ingress and publication. Keep
// every parent active until all required transfers have finished.
#[test]
fn saturated_cold_actions_stage_and_publish_without_releasing_parent_slots() -> Result<()> {
    for with_hit in [false, true] {
        let directory = tempfile::tempdir()?;
        let limit = if with_hit { 3 } else { 2 };
        let service = service_with_limits(
            directory.path(),
            1024 * 1024,
            SessionLimits {
                max_sessions: limit,
                ..test_session_limits()
            },
        )?;
        let origin = test_peer(3);
        let hit = if with_hit {
            Some(admit_saturated_hit(&service, origin)?)
        } else {
            None
        };
        let actions = (1..=2)
            .map(|job| admit_cold_stage_action(&service, origin, job))
            .collect::<Result<Vec<_>>>()?;
        let waiting = (0..limit)
            .map(|_| service.open_admission(origin))
            .collect::<Result<Vec<_>>>()?;
        let full = service.telemetry()?;
        assert_eq!((full.action_in_use, full.admission_in_use), (limit, limit));
        assert_eq!(full.required_delivery_in_use, 0);

        let pins = stage_cold_actions(&service, &actions)?;
        let staged = service.telemetry()?;
        assert_eq!(staged.action_in_use, limit);
        assert_eq!(staged.required_delivery_in_use, 0);
        if let Some((ticket, blob)) = hit {
            assert_eq!(
                service.authorize_blob_sources(ticket, Publisher::Client, &[blob])?,
                vec![Some(test_peer(1))]
            );
        }
        for (ticket, worker, _) in &actions {
            let output = manifest(b"compiled object");
            let blob = output.outputs["obj"].test_file_blob();
            service.begin(*ticket, *worker, output.clone())?;
            service.publish_worker(*ticket, &output, &[(blob, b"compiled object")])?;
            assert_eq!(service.commit(*ticket, *worker)?, output);
        }
        assert_eq!(service.telemetry()?.action_in_use, limit);
        for (ticket, _, _) in actions {
            service.close(ticket, Publisher::Client)?;
        }
        if let Some((ticket, _)) = hit {
            service.close(ticket, Publisher::Client)?;
        }
        for ticket in waiting {
            service.cancel_admission(ticket, origin)?;
        }
        let empty = service.telemetry()?;
        assert_eq!(
            (
                empty.action_in_use,
                empty.admission_in_use,
                empty.required_delivery_in_use,
                empty.advisory_delivery_in_use
            ),
            (0, 0, 0, 0)
        );
        assert_eq!(
            empty.tickets.context("missing ticket counts")?.registered,
            0
        );
        drop(pins);
        drop(service);
    }
    Ok(())
}

fn admit_saturated_hit(service: &TestService, origin: crate::PeerId) -> Result<(Ticket, BlobRef)> {
    let req = request()?;
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        req.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("missing warm producer")
    };
    let worker = delegate_input(service, ticket, &req, origin, 100)?;
    service.inputs_staged(ticket, worker)?;
    let output = manifest(b"warm object");
    let blob = output.outputs["obj"].test_file_blob();
    service.begin(ticket, worker, output.clone())?;
    service.publish_worker(ticket, &output, &[(blob, b"warm object")])?;
    assert_eq!(service.commit(ticket, worker)?, output);
    service.close(ticket, Publisher::Client)?;
    let NativeAdmission::Hit { ticket, .. } = service.admit(
        None,
        req,
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("missing warm hit")
    };
    Ok((ticket, blob))
}

type ColdStageAction = (Ticket, Publisher, [(TreeId, String); 2]);

fn admit_cold_stage_action(
    service: &TestService,
    origin: crate::PeerId,
    job: u64,
) -> Result<ColdStageAction> {
    let first_bytes = format!("cold source {job}");
    let second_bytes = format!("cold header {job}");
    let first = input_tree(&[("source", first_bytes.as_bytes())])?;
    let second = input_tree(&[("header", second_bytes.as_bytes())])?;
    let a = first.id()?;
    let b = second.id()?;
    let recipe = TreeRecipe::union(first.root, [a, b]);
    let composed = recipe.compose(&BTreeMap::from([(a, &first), (b, &second)]))?;
    let mut req = request()?;
    req.root = ExecutionRoot {
        id: composed.id()?,
        recipe,
    };
    req.input_trees = BTreeSet::from([a, b]);
    req.fingerprint
        .components
        .insert("unique".into(), ContentId::of(first_bytes.as_bytes()));
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        req.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::from([(a, first), (b, second)]),
    )?
    else {
        bail!("missing cold producer")
    };
    let worker = delegate_input(service, ticket, &req, origin, job)?;
    assert!(matches!(
        service.admit(
            None,
            req,
            Publisher::Client,
            ActionMode::Reuse,
            BTreeMap::new(),
        )?,
        NativeAdmission::InFlight { .. }
    ));
    Ok((ticket, worker, [(a, first_bytes), (b, second_bytes)]))
}

fn stage_cold_actions(
    service: &TestService,
    actions: &[ColdStageAction],
) -> Result<Vec<crate::TreeLease>> {
    let mut reads = Vec::new();
    for (ticket, worker, trees) in actions {
        let (id, _) = &trees[0];
        let read = service.open_tree(*id, *worker, *ticket)?;
        assert_eq!(read.manifest.id()?, *id);
        reads.push(read);
    }
    assert_eq!(service.telemetry()?.required_delivery_in_use, actions.len());

    // Stage every first tree, deliberately retain its read ticket, then
    // open each next tree before any parent is completed or closed.
    let mut pins = Vec::new();
    for ((ticket, worker, trees), read) in actions.iter().zip(&reads) {
        let (_, bytes) = &trees[0];
        pins.push(stage_saturated_input(
            service,
            *ticket,
            *worker,
            read,
            bytes.as_bytes(),
        )?);
    }
    for (index, (ticket, worker, trees)) in actions.iter().enumerate() {
        let (id, bytes) = &trees[1];
        let Publisher::Worker { peer, job } = *worker else {
            bail!("missing worker")
        };
        let stale = Publisher::Worker {
            peer,
            job: job + 100,
        };
        assert!(service.open_tree(*id, stale, *ticket).is_err());
        let next = service.open_tree(*id, *worker, *ticket)?;
        let old_blob = BlobRef {
            id: ContentId::of(trees[0].1.as_bytes()),
            size: trees[0].1.len() as u64,
        };
        assert!(
            service
                .authorize_blob_sources(reads[index].ticket, *worker, &[old_blob])
                .is_err()
        );
        service.close_tree_delivery(reads[index].ticket, *worker)?; // delayed close cannot revoke the new read
        let blob = BlobRef {
            id: ContentId::of(bytes.as_bytes()),
            size: bytes.len() as u64,
        };
        assert!(
            service
                .authorize_blob_sources(next.ticket, stale, &[blob])
                .is_err()
        );
        assert!(service.close_tree_delivery(next.ticket, stale).is_err());
        pins.push(stage_saturated_input(
            service,
            *ticket,
            *worker,
            &next,
            bytes.as_bytes(),
        )?);
        service.inputs_staged(*ticket, *worker)?;
        assert!(
            service
                .authorize_blob_sources(next.ticket, *worker, &[blob])
                .is_err()
        );
        service.close_tree_delivery(next.ticket, *worker)?;
    }
    Ok(pins)
}

fn stage_saturated_input(
    service: &TestService,
    action: Ticket,
    worker: Publisher,
    read: &TreeRead,
    bytes: &[u8],
) -> Result<crate::TreeLease> {
    let tree = read.manifest.id()?;
    let blob = BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    };
    assert!(service.worker.open_available_physical(blob)?.is_none());
    service.request_inputs(read.ticket, worker, vec![blob])?;
    let origin = test_peer(3);
    let InputPoll::Demand { input, offer } = service.poll_initial_input(action, origin)? else {
        bail!("cold input never requested")
    };
    assert_eq!(input, InputDemand { tree, blob });
    upload_encoded(&service.ingress, offer.ticket, origin, blob, bytes)?;
    run(service.complete_input(action, origin, input, offer.ticket))?;
    let pin = service.worker.publish_tree_pinned(&read.manifest, vec![])?;
    assert_eq!(pin.id(), tree);
    service.input_received(read.ticket, worker, blob)?;
    Ok(pin)
}

#[test]
fn parent_termination_releases_required_delivery_even_with_live_child_reference() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let service = service_with_limits(
        directory.path(),
        1024 * 1024,
        SessionLimits {
            max_sessions: 1,
            ..test_session_limits()
        },
    )?;
    let origin = test_peer(3);
    let tree = input_tree(&[("source", b"cold")])?;
    let id = tree.id()?;
    let blob = BlobRef {
        id: ContentId::of(b"cold"),
        size: 4,
    };
    let mut req = request()?;
    req.root = ExecutionRoot {
        id,
        recipe: TreeRecipe::union(tree.root, [id]),
    };
    req.input_trees = BTreeSet::from([id]);
    for job in 1..=4 {
        let NativeAdmission::Compile { ticket } = service.admit(
            None,
            req.clone(),
            Publisher::Client,
            ActionMode::Reuse,
            BTreeMap::from([(id, tree.clone())]),
        )?
        else {
            bail!("previous producer not released")
        };
        let worker = delegate_input(&service, ticket, &req, origin, job)?;
        let read = service.open_tree(id, worker, ticket)?;
        let child = service.get(read.ticket)?;
        let Publisher::Worker { peer, job } = worker else {
            bail!("missing worker")
        };
        service.revoke_worker_job(
            peer,
            crate::wire::ReceiptClaim {
                ticket,
                job: job + 1,
            },
        )?;
        assert_eq!(
            service.authorize_blob_sources(read.ticket, worker, &[blob])?,
            vec![None]
        );
        match job {
            1 => service.cancel_admission(ticket, origin)?,
            2 => service.revoke_worker_job(peer, crate::wire::ReceiptClaim { job, ticket })?,
            3 => {
                NativeSessions::lock(&service.get(ticket)?)?.expires = Instant::now();
                assert_eq!(service.reap()?, 2);
            }
            _ => {
                service.fail(ticket, worker)?;
                service.close(ticket, Publisher::Client)?;
            }
        }
        assert!(
            service
                .authorize_blob_sources(read.ticket, worker, &[blob])
                .is_err()
        );
        assert!(service.open_tree(id, worker, ticket).is_err());
        let status = service.telemetry()?;
        assert_eq!(
            (status.action_in_use, status.required_delivery_in_use),
            (0, 0)
        );
        assert!(NativeSessions::lock(&child)?.capacity.is_none());
        drop(child);
    }
    drop(service);
    Ok(())
}

#[cfg(target_os = "linux")]
fn admit_advisory_seed(
    service: &TestService,
    directory: &std::path::Path,
    origin: crate::PeerId,
) -> Result<(Ticket, Publisher, TreeId)> {
    let identity = crate::IncrementalIdentity {
        family: ContentId::of(b"seed family"),
        disambiguator: ContentId::of(b"seed compatibility"),
    };
    let root = directory.join("seed");
    std::fs::create_dir(&root)?;
    std::fs::write(root.join("query-cache"), b"seed")?;
    let seed = service.worker.capture_tree(&root)?;
    let seed_id = seed.id();
    service
        .worker
        .remember_incremental(identity, service.worker.begin_incremental()?, seed)?;
    let mut advisory = request()?;
    advisory.incremental = Some(identity);
    let NativeAdmission::Compile { ticket: parent } = service.admit(
        None,
        advisory.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("missing advisory action")
    };
    let peer = test_peer(2);
    let job = 20;
    service.schedule(parent, &advisory, origin, selection(), |_, _| {
        Ok(ScheduleReply::Assigned(WorkerAllocation {
            worker_name: Some("seed receiver".into()),
            peer,
            job,
            routes: sccache_peer_identity::RouteSet::new("127.0.0.1:12345".parse()?, []),
            auth: "test".into(),
        }))
    })?;
    let receiver = Publisher::Worker { peer, job };
    service.inputs_staged(parent, receiver)?;
    Ok((parent, receiver, seed_id))
}

#[cfg(target_os = "linux")]
#[test]
fn advisory_delivery_is_independent_of_required_staging_and_reclaimed_on_worker_loss() -> Result<()>
{
    let directory = tempfile::tempdir()?;
    let service = service_with_limits(
        directory.path(),
        1024 * 1024,
        SessionLimits {
            max_sessions: 2,
            ..test_session_limits()
        },
    )?;
    let origin = test_peer(3);
    let (parent, receiver, seed_id) = admit_advisory_seed(&service, directory.path(), origin)?;
    let Publisher::Worker { peer, job } = receiver else {
        bail!("missing seed worker");
    };
    let tree = input_tree(&[("source", b"cold source independent")])?;
    let id = tree.id()?;
    let mut cold = request()?;
    cold.root = ExecutionRoot {
        id,
        recipe: TreeRecipe::union(tree.root, [id]),
    };
    cold.input_trees = BTreeSet::from([id]);
    cold.fingerprint
        .components
        .insert("unique".into(), ContentId::of(b"cold"));
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        cold.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::from([(id, tree)]),
    )?
    else {
        bail!("missing cold action")
    };
    let worker = delegate_input(&service, ticket, &cold, origin, 21)?;
    assert_eq!(service.telemetry()?.action_in_use, 2);
    let (a, b, read) = run(async {
        tokio::join!(
            service.open_incremental(parent, receiver),
            service.open_incremental(parent, receiver),
            async { service.open_tree(id, worker, ticket) },
        )
    });
    let (a, b) = (a?, b?);
    let ((Some(seed), None) | (None, Some(seed))) = (a, b) else {
        bail!("expected exactly one advisory ticket");
    };
    assert_eq!(seed.manifest.id()?, seed_id);
    let read = read?;
    let stats = service.telemetry()?;
    assert_eq!(
        (
            stats.advisory_delivery_in_use,
            stats.required_delivery_in_use
        ),
        (1, 1)
    );
    let pin = stage_saturated_input(&service, ticket, worker, &read, b"cold source independent")?;
    service.inputs_staged(ticket, worker)?;
    let result = manifest(b"object");
    let blob = result.outputs["obj"].test_file_blob();
    service.begin(ticket, worker, result.clone())?;
    service.publish_worker(ticket, &result, &[(blob, b"object")])?;
    assert_eq!(service.commit(ticket, worker)?, result);
    service.revoke_worker_job(
        peer,
        crate::wire::ReceiptClaim {
            ticket: parent,
            job,
        },
    )?;
    let blob = BlobRef {
        id: ContentId::of(b"seed"),
        size: 4,
    };
    assert!(
        service
            .authorize_blob_sources(seed.ticket, receiver, &[blob])
            .is_err()
    );
    assert_eq!(service.telemetry()?.advisory_delivery_in_use, 0);
    service.close(ticket, Publisher::Client)?;
    assert_eq!(service.telemetry()?.action_in_use, 0);
    drop(pin);
    Ok(())
}

#[test]
fn session_telemetry_reports_contended_tickets_without_waiting() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let service = service(temp.path())?;
    let ticket = service.register(Kind::Action, Publisher::Client, Phase::Failed, None, None)?;
    let shared = service.get(ticket)?;
    let state = NativeSessions::lock(&shared)?;
    let original_expiry = state.expires;
    let busy = service
        .telemetry()?
        .tickets
        .context("tickets unavailable")?;
    assert_eq!((busy.registered, busy.busy, busy.failed), (1, 1, 0));
    drop(state);
    let status = service.telemetry()?;
    assert_eq!(status.max_sessions, 8);
    let tickets = status.tickets.context("tickets unavailable")?;
    assert_eq!(
        (
            tickets.registered,
            tickets.action,
            tickets.failed,
            tickets.busy
        ),
        (1, 1, 1, 0)
    );
    assert_eq!(NativeSessions::lock(&shared)?.expires, original_expiry);
    let map = service.sessions()?;
    assert!(service.telemetry()?.tickets.is_none());
    drop(map);
    drop(service);
    Ok(())
}

fn import_test_package(store: &NativeStore, bytes: &[u8]) -> Result<crate::VerifiedPackage> {
    use sha2::{Digest, Sha256};
    let mut archive = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_mode(0o644);
    header.set_size(bytes.len() as u64);
    header.set_cksum();
    archive.append_data(&mut header, "sample-1.0.0/Cargo.toml", bytes)?;
    let archive = archive.into_inner()?;
    store.import_package(
        PackageIdentity {
            sha256: Sha256::digest(&archive).into(),
            compression: crate::PackageCompression::Tar,
        },
        crate::ArchiveLength::Exact(archive.len() as u64),
        test_package_policy()?,
        &archive[..],
        crate::PackageDecoder::InProcess,
    )
}

#[test]
fn build_package_retention_pins_verified_index_independently_of_action_slots() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let owner = test_peer(2);
    let other = test_peer(3);
    let group = service.open_retention(owner)?;
    let concurrent = service.open_retention(other)?;
    let bytes = b"immutable package source";
    let imported = import_test_package(&service.worker, bytes)?;
    let package = imported.retained_package();
    let blob = BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    };
    let id = package.receipt.tree;
    let unrelated = import_test_package(&service.worker, b"unrelated package")?;
    let unrelated_id = unrelated.tree().id();
    drop(unrelated);

    let mut forged = package.clone();
    forged.receipt.source.size += 1;
    assert!(!run(service.retain_package(group, forged, owner))?);
    assert!(run(service.retain_package(group, package.clone(), other)).is_err());

    let (a, b, same_group) = run(async {
        tokio::try_join!(
            service.retain_package(group, package.clone(), owner),
            service.retain_package(concurrent, package.clone(), other),
            service.retain_package(group, package.clone(), owner)
        )
    })?;
    assert!(a && b && same_group);
    assert!(run(service.retain_package(group, package.clone(), owner))?);
    let mut conflicting = package.clone();
    conflicting.receipt.source.size += 1;
    assert!(run(service.retain_package(group, conflicting, owner)).is_err());
    drop(imported);

    assert_eq!(service.worker.evict_tree(id)?, Eviction::Pinned);
    assert!(matches!(
        service.worker.evict_tree(unrelated_id)?,
        Eviction::Removed { .. }
    ));
    assert_eq!(
        service.retained_sources(group, owner, &[blob])?,
        vec![test_peer(1)]
    );
    assert!(service.retained_sources(group, other, &[blob]).is_err());
    assert!(
        service
            .retained_sources(group, owner, &[BlobRef { size: 1, ..blob }])
            .is_err()
    );

    service.close_retention(group, owner)?;
    assert_eq!(service.worker.evict_tree(id)?, Eviction::Pinned);
    assert_eq!(
        service.retained_sources(concurrent, other, &[blob])?,
        vec![test_peer(1)]
    );
    service.close_retention(concurrent, other)?;
    assert!(
        service
            .retained_sources(concurrent, other, &[blob])
            .is_err()
    );

    let start = Instant::now();
    loop {
        match service.worker.evict_tree(id)? {
            Eviction::Removed { .. } => break,
            Eviction::Pinned if start.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => bail!("unexpected package eviction after closing leases: {result:?}"),
        }
    }
    assert!(
        service
            .worker
            .lookup_package(package.receipt.source.identity, test_package_policy()?)?
            .is_none()
    );
    let later = service.open_retention(owner)?;
    assert!(!run(service.retain_package(later, package, owner))?);
    service.close_retention(later, owner)?;
    drop(service);
    Ok(())
}

#[test]
fn retention_recovers_after_worker_owner_capacity_is_released() -> Result<()> {
    use crate::wire::{OwnerLeaseReply, OwnerLeaseRequest, OwnerObject};

    let dir = tempfile::tempdir()?;
    let service = service_with_owner_budget(dir.path(), 4096)?;
    let owner = test_peer(1);
    let worker = Publisher::Worker {
        peer: owner,
        job: 42,
    };
    let group = service.open_retention(owner)?;
    let result = manifest(b"immutable result");
    let blob = result.outputs["obj"].test_file_blob();
    let id = result.id()?;
    let NativeAdmission::Compile { ticket } = service.admit_as(
        owner,
        None,
        request()?,
        worker,
        ActionMode::Refresh,
        BTreeMap::new(),
    )?
    else {
        bail!("expected compilation");
    };
    service.begin(ticket, worker, result.clone())?;
    service.publish_worker(ticket, &result, &[(blob, b"immutable result")])?;
    service.commit(ticket, worker)?;

    // A competing independent owner occupies the remaining worker budget.
    let competing = Ticket(rand::random());
    assert!(matches!(
        service
            .transport
            .leases
            .handle(OwnerLeaseRequest::Acquire {
                group: competing,
                create: true,
                object: OwnerObject::Result {
                    id,
                    manifest: Arc::new(result.clone())
                },
            })?,
        OwnerLeaseReply::Acquired(_)
    ));
    let error = service
        .retain_result(group, ticket, id, owner)
        .expect_err("capacity pressure");
    assert!(error.is::<NativeServiceBusy>(), "{error:#}");
    assert!(error.is::<crate::OwnerLeaseError>());
    assert!(service.retained_sources(group, owner, &[blob]).is_err());
    assert_eq!(service.status(ticket)?, NativeStatus::Ready(result));

    assert_eq!(
        service
            .transport
            .leases
            .handle(OwnerLeaseRequest::Release { group: competing })?,
        OwnerLeaseReply::Released
    );
    service.retain_result(group, ticket, id, owner)?;
    service.close(ticket, Publisher::Client)?;
    assert_eq!(
        service.retained_sources(group, owner, &[blob])?,
        vec![owner]
    );
    let (file, encoding) = service
        .worker
        .open_available_physical(blob)?
        .context("retained result missing")?;
    let mut reader = crate::BlobReader::open(file, encoding)?;
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"immutable result");
    service.close_retention(group, owner)?;
    drop(service);
    Ok(())
}

#[test]
fn retention_group_survives_action_close_refresh_and_exceeds_action_slots() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let owner = test_peer(1);
    let other = test_peer(2);
    let group = service.open_retention(owner)?;
    let expiring = service.open_retention(owner)?;
    let mut retained = Vec::new();
    let key = request()?.action_fingerprint()?.key()?;
    // More results than the entire action ticket capacity. Repeated refresh
    // of one action must not replace already-retained immutable output bytes.
    for value in 0_u8..24 {
        let bytes = [value; 8];
        let result = manifest(&bytes);
        let blob = result.outputs["obj"].test_file_blob();
        let NativeAdmission::Compile { ticket } = service.admit(
            None,
            request()?,
            worker,
            ActionMode::Refresh,
            BTreeMap::new(),
        )?
        else {
            bail!("expected fresh action");
        };
        assert!(
            service
                .retain_result(group, ticket, result.id()?, owner)
                .is_err()
        );
        service.begin(ticket, worker, result.clone())?;
        service.publish_worker(ticket, &result, &[(blob, &bytes)])?;
        service.commit(ticket, worker)?;
        assert!(
            service
                .retain_result(group, ticket, result.id()?, other)
                .is_err()
        );
        service.retain_result(group, ticket, result.id()?, owner)?;
        service.retain_result(group, ticket, result.id()?, owner)?;
        if value == 23 {
            service.retain_result(expiring, ticket, result.id()?, owner)?;
        }
        service.close(ticket, Publisher::Client)?;
        retained.push((blob, bytes));
    }
    assert!(matches!(
        service.worker.evict(key)?,
        Eviction::Removed { .. }
    ));
    service.worker.collect_garbage(32)?;
    for (blob, bytes) in retained {
        assert!(service.retained_sources(group, other, &[blob]).is_err());
        assert_eq!(
            service.retained_sources(group, owner, &[blob])?,
            vec![test_peer(1)]
        );
        let (file, encoding) = service
            .worker
            .open_available_physical(blob)?
            .context("missing retained worker blob")?;
        let mut reader = crate::BlobReader::open(file, encoding)?;
        let mut actual = Vec::new();
        reader.read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
    }
    assert!(service.renew_retention(group, other).is_err());
    assert!(service.close_retention(group, other).is_err());
    service.close_retention(group, owner)?;
    assert_eq!(
        service
            .retained
            .reap(Instant::now() + Duration::from_secs(11))?,
        1
    );
    assert!(service.renew_retention(expiring, owner).is_err());
    drop(service);
    Ok(())
}

#[test]
fn interrupted_incremental_upload_releases_claim_and_rejects_failed_finish() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = ingress_service(NativeStore::open(dir.path())?)?;
    let client = test_peer(2);
    let tree = input_tree(&[("obj", b"object")])?;
    let offer = service.offer(Ticket(rand::random()), client, tree.clone())?;
    let ticket = offer.ticket;
    let blob = offer.missing[0];
    let (interrupted_claim, mut interrupted) =
        service.prepare_upload(ticket, client, blob, BlobEncoding::Raw)?;
    interrupted.feed(b"obj")?;
    assert!(matches!(
        service.prepare_upload(ticket, client, blob, BlobEncoding::Raw),
        Err(error) if error.is::<NativeServiceBusy>()
    ));
    drop((interrupted_claim, interrupted));
    let (failed_claim, mut failed) =
        service.prepare_upload(ticket, client, blob, BlobEncoding::Raw)?;
    failed.feed(b"object")?;
    assert!(failed.feed(b"x").is_err());
    assert!(
        failed
            .finish()
            .and_then(|stage| failed_claim.finish(stage))
            .is_err()
    );
    let (claim, mut complete) = service.prepare_upload(ticket, client, blob, BlobEncoding::Raw)?;
    complete.feed(b"ob")?;
    complete.feed(b"ject")?;
    claim.finish(complete.finish()?)?;
    assert!(matches!(
        service.prepare_upload(ticket, client, blob, BlobEncoding::Raw),
        Err(error) if error.is::<NativeUploadAlreadyStaged>()
    ));
    assert_eq!(run(service.commit(ticket))?, tree.id()?);
    assert_eq!(run(service.commit(ticket))?, tree.id()?);
    assert!(matches!(
        service.prepare_upload(ticket, client, blob, BlobEncoding::Raw),
        Err(error) if error.is::<NativeUploadAlreadyStaged>()
    ));
    assert!(matches!(
        service.prepare_upload(ticket, test_peer(3), blob, BlobEncoding::Raw),
        Err(error) if error.is::<NativeLeaseRejected>()
    ));
    assert!(
        service
            .prepare_upload(
                ticket,
                client,
                BlobRef {
                    size: blob.size + 1,
                    ..blob
                },
                BlobEncoding::Raw
            )
            .is_err()
    );
    Ok(())
}

fn retain_projection_fixture(
    service: &TestService,
    group: Ticket,
    owner: crate::PeerId,
    bytes: &[u8],
) -> Result<BlobRef> {
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let result = manifest(bytes);
    let blob = result.outputs["obj"].test_file_blob();
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request()?,
        worker,
        ActionMode::Refresh,
        BTreeMap::new(),
    )?
    else {
        bail!("expected fresh action");
    };
    service.begin(ticket, worker, result.clone())?;
    service.publish_worker(ticket, &result, &[(blob, bytes)])?;
    service.commit(ticket, worker)?;
    service.retain_result(group, ticket, result.id()?, owner)?;
    service.close(ticket, Publisher::Client)?;
    Ok(blob)
}

#[test]
fn retained_archive_projection_registers_only_authorized_derived_content() -> Result<()> {
    use crate::{
        OwnerProjection,
        archive::{ArchiveProjection, small_test_archive},
    };
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let owner = test_peer(1);
    let other = test_peer(2);
    let group = service.open_retention(owner)?;
    let unrelated = service.open_retention(other)?;
    let archive = small_test_archive(b"frontend metadata")?;
    let plain = b"ordinary content";
    let original = retain_projection_fixture(&service, group, owner, &archive)?;
    let plain = retain_projection_fixture(&service, group, owner, plain)?;
    let projected = ArchiveProjection::derive(original, &archive)?
        .context("missing archive recipe")?
        .projected();
    assert!(
        service
            .retained_sources(group, owner, &[projected])
            .is_err()
    );
    assert!(run(service.project_retained_archives(group, other, &[original])).is_err());
    assert!(run(service.project_retained_archives(unrelated, other, &[original])).is_err());
    assert!(
        run(service.project_retained_archives(
            group,
            owner,
            &[
                original,
                BlobRef {
                    size: plain.size + 1,
                    ..plain
                }
            ]
        ))
        .is_err()
    );
    assert!(
        service
            .transport
            .leases
            .open_projected(projected)?
            .is_none()
    );

    let batch = [plain, original, original];
    let expected = vec![
        OwnerProjection::Unchanged,
        OwnerProjection::Projected(projected),
        OwnerProjection::Projected(projected),
    ];
    assert_eq!(
        run(service.project_retained_archives(group, owner, &batch))?,
        expected
    );
    assert_eq!(
        run(service.project_retained_archives(group, owner, &batch))?,
        expected
    );
    assert_eq!(
        service.retained_sources(group, owner, &[original, projected, plain])?,
        vec![test_peer(1); 3]
    );
    assert!(
        service
            .retained_sources(unrelated, other, &[projected])
            .is_err()
    );
    assert!(run(service.project_retained_archives(group, owner, &[projected])).is_err());
    assert!(service.worker.open_available_blob(projected)?.is_none());
    let mut actual = Vec::new();
    service
        .transport
        .leases
        .open_projected(projected)?
        .context("missing owner projection")?
        .read_to_end(&mut actual)?;
    assert_eq!(ContentId::of(&actual), projected.id);
    service.close_retention(group, owner)?;
    assert!(
        service
            .retained_sources(group, owner, &[projected])
            .is_err()
    );
    service.close_retention(unrelated, other)?;
    drop(service);
    Ok(())
}

fn retained_input_action(
    service: &TestService,
    origin: crate::PeerId,
    projected: BlobRef,
    other: BlobRef,
) -> Result<(Ticket, Ticket, Publisher)> {
    use crate::{TreeEntry, TreePath};
    let metadata = empty_root().root;
    let tree = TreeManifest {
        root: metadata,
        entries: BTreeMap::from([
            (
                TreePath::new(b"projected".to_vec())?,
                TreeEntry::File {
                    blob: projected,
                    metadata,
                },
            ),
            (
                TreePath::new(b"other".to_vec())?,
                TreeEntry::File {
                    blob: other,
                    metadata,
                },
            ),
        ]),
    };
    let id = tree.id()?;
    let mut request = request()?;
    request.root = ExecutionRoot {
        id,
        recipe: TreeRecipe::union(metadata, [id]),
    };
    request.input_trees = BTreeSet::from([id]);
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request.clone(),
        Publisher::Client,
        ActionMode::Refresh,
        BTreeMap::from([(id, tree)]),
    )?
    else {
        bail!("expected fresh input action");
    };
    // A different receiver tests inter-worker routing. The fixture owner
    // service itself resides on peer 1.
    let peer = test_peer(4);
    let worker = Publisher::Worker { peer, job: 17 };
    service.schedule(ticket, &request, origin, selection(), |_, _| {
        Ok(ScheduleReply::Assigned(WorkerAllocation {
            worker_name: Some("fixture-worker".into()),
            peer,
            job: 17,
            routes: sccache_peer_identity::RouteSet::new("127.0.0.1:12345".parse()?, []),
            auth: "test".into(),
        }))
    })?;
    Ok((
        ticket,
        service.open_tree(id, worker, ticket)?.ticket,
        worker,
    ))
}

#[test]
fn retained_input_sources_require_exact_tree_and_live_origin_group() -> Result<()> {
    use crate::{OwnerProjection, archive::small_test_archive};
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let origin = test_peer(2);
    let unrelated = test_peer(3);
    let group = service.open_retention(origin)?;
    let other_group = service.open_retention(unrelated)?;
    let original = retain_projection_fixture(
        &service,
        group,
        origin,
        &small_test_archive(b"frontend metadata")?,
    )?;
    let projected =
        match run(service.project_retained_archives(group, origin, &[original]))?.as_slice() {
            [OwnerProjection::Projected(blob)] => *blob,
            _ => bail!("expected a projected archive"),
        };
    let other = retain_projection_fixture(&service, other_group, unrelated, b"other owner")?;
    let (ticket, read, worker) = retained_input_action(&service, origin, projected, other)?;
    let Publisher::Worker { peer, .. } = worker else {
        bail!("expected delegated worker");
    };
    let batch = [projected, other, projected];
    assert_eq!(
        service.authorize_blob_sources(read, worker, &batch)?,
        vec![Some(test_peer(1)), None, Some(test_peer(1))]
    );
    assert!(
        service
            .authorize_blob_sources(read, worker, &[original])
            .is_err()
    );
    assert!(
        service
            .authorize_blob_sources(
                read,
                worker,
                &[BlobRef {
                    size: projected.size + 1,
                    ..projected
                }]
            )
            .is_err()
    );
    assert!(
        service
            .authorize_blob_sources(read, Publisher::Worker { peer, job: 18 }, &batch)
            .is_err()
    );
    assert_eq!(
        service
            .retained
            .reap(Instant::now() + Duration::from_secs(11))?,
        2
    );
    assert_eq!(
        service.authorize_blob_sources(read, worker, &batch)?,
        vec![None; 3]
    );
    service.close(read, worker)?;
    service.close(ticket, Publisher::Client)?;
    drop(service);
    Ok(())
}

#[tokio::test]
async fn terminal_receipt_waits_for_exact_action_ownership() -> Result<()> {
    use crate::wire::ReceiptClaim;
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let worker = test_peer(1);
    let owner = Publisher::Worker {
        peer: worker,
        job: 42,
    };
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request()?,
        owner,
        ActionMode::Reuse,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected compilation");
    };
    let claim = ReceiptClaim { job: 42, ticket };
    tokio::time::timeout(
        Duration::from_secs(2),
        service.wait_receipt_release(ReceiptClaim { job: 43, ticket }, worker),
    )
    .await??;
    let mut waiting = Box::pin(service.wait_receipt_release(claim, worker));
    poll_fn(|cx| {
        assert!(waiting.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    service.fail(ticket, owner)?;
    poll_fn(|cx| {
        assert!(waiting.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    service.close(ticket, Publisher::Client)?;
    tokio::time::timeout(Duration::from_secs(2), waiting).await??;
    drop(service);
    Ok(())
}

#[tokio::test]
async fn delegation_watch_resolves_only_after_assignment_commit() -> Result<()> {
    use crate::wire::DelegationWatch;
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let worker = test_peer(1);
    for accepted in [false, true] {
        let action = request()?;
        let NativeAdmission::Compile { ticket } = service.admit(
            None,
            action.clone(),
            Publisher::Client,
            ActionMode::Reuse,
            BTreeMap::new(),
        )?
        else {
            bail!("expected compilation");
        };
        let SchedulePreparation::Dispatch(reservation) =
            service.prepare_schedule(ticket, &action, test_peer(9), selection())?
        else {
            bail!("expected allocation reservation");
        };
        let watch = DelegationWatch {
            ticket,
            job: 42,
            declaration: action.declaration_digest()?,
        };
        let mut waiting = Box::pin(service.wait_execution(watch, worker));
        poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let wrong = DelegationWatch {
            declaration: [0; 32],
            ..watch
        };
        assert!(service.wait_execution(wrong, worker).await.is_err());
        let reply = if accepted {
            ScheduleReply::Assigned(WorkerAllocation {
                peer: worker,
                worker_name: None,
                routes: sccache_peer_identity::RouteSet::new("127.0.0.1:10501".parse()?, []),
                job: 42,
                auth: "proof".into(),
            })
        } else {
            ScheduleReply::Unavailable {
                message: "rejected".into(),
            }
        };
        reservation.finish(reply)?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), waiting)
                .await?
                .is_ok(),
            accepted
        );
        assert!(
            service
                .wait_execution(DelegationWatch { job: 43, ..watch }, worker)
                .await
                .is_err()
        );
        service.close(ticket, Publisher::Client)?;
    }
    drop(service);
    Ok(())
}

async fn observe_producer(
    service: &TestService,
    ticket: Ticket,
    owner: crate::PeerId,
) -> Result<crate::wire::AdmissionWatch> {
    let reply = service
        .sessions
        .admit(
            ticket,
            owner,
            None,
            request()?,
            ActionMode::Reuse.into(),
            BTreeMap::new(),
        )
        .await?
        .into_reply();
    let NativeAdmission::InFlight { generation, .. } = reply else {
        bail!("expected an existing producer");
    };
    Ok(crate::wire::AdmissionWatch { ticket, generation })
}

#[tokio::test]
async fn admission_watch_survives_idle_expiry_and_observes_exact_producer() -> Result<()> {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let owner = test_peer(3);
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let NativeAdmission::Compile { ticket: producer } =
        service.admit(None, request()?, worker, ActionMode::Reuse, BTreeMap::new())?
    else {
        bail!("expected compilation");
    };
    let waiter = service.open_admission(owner)?;
    let watch = observe_producer(&service, waiter, owner).await?;
    assert!(service.wait_admission(test_peer(4), watch).await.is_err());
    let mut waiting = Box::pin(service.wait_admission(owner, watch));
    poll_fn(|cx| {
        assert!(waiting.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    // Force the idle deadline past while the live watch owns admission.
    NativeSessions::lock(&service.get(waiter)?)?.expires = Instant::now();
    assert_eq!(service.reap()?, 0);
    // Loss of the subscription gives the ticket a normal idle lease. The
    // producer remains independent and a reconnect can observe it again.
    drop(waiting);
    let mut waiting = Box::pin(service.wait_admission(owner, watch));
    poll_fn(|cx| {
        assert!(waiting.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    service.close(producer, Publisher::Client)?;
    let NativeAdmission::Compile { ticket: successor } =
        service.admit(None, request()?, worker, ActionMode::Reuse, BTreeMap::new())?
    else {
        bail!("expected successor compilation");
    };
    // The old wait must resolve even though this key is already compiling
    // again, including a retry after the first response was lost.
    tokio::time::timeout(Duration::from_secs(2), waiting).await??;
    tokio::time::timeout(Duration::from_secs(2), service.wait_admission(owner, watch)).await??;
    let next = observe_producer(&service, waiter, owner).await?;
    assert_ne!(watch.generation, next.generation);
    assert!(service.wait_admission(owner, watch).await.is_err());
    let mut waiting = Box::pin(service.wait_admission(owner, next));
    poll_fn(|cx| {
        assert!(waiting.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    service.cancel_admission(waiter, owner)?;
    assert!(
        tokio::time::timeout(Duration::from_secs(2), waiting)
            .await?
            .is_err()
    );
    assert_eq!(service.status(successor)?, NativeStatus::Compiling);
    service.close(successor, Publisher::Client)?;
    drop(service);
    Ok(())
}

#[tokio::test]
async fn cancelled_admission_watch_cannot_succeed_after_producer_releases() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let owner = test_peer(3);
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let NativeAdmission::Compile { ticket: producer } =
        service.admit(None, request()?, worker, ActionMode::Reuse, BTreeMap::new())?
    else {
        bail!("expected compilation");
    };
    let waiter = service.open_admission(owner)?;
    let watch = observe_producer(&service, waiter, owner).await?;
    let mut waiting = Box::pin(service.wait_admission(owner, watch));
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(std::future::Future::poll(
            waiting.as_mut(),
            cx
        )))
        .await
        .is_pending()
    );
    // Both branches become ready before the watch gets polled again.
    service.close(producer, Publisher::Client)?;
    service.cancel_admission(waiter, owner)?;
    let error = tokio::time::timeout(Duration::from_secs(2), waiting)
        .await?
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<NativeLeaseRejected>(),
        Some(&NativeLeaseRejected::Expired)
    );
    assert!(!service.abandon_admission(waiter, owner)?);
    drop(service);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one leased seed must survive head replacement and verify the successor and incompatible identity"
)]
fn incremental_delivery_pins_verified_remote_head_and_scopes_sources() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let service = service(directory.path())?;
    let sender = &service.worker;
    let receiver = NativeStore::open(&directory.path().join("receiver"))?;
    let identity = crate::IncrementalIdentity {
        family: ContentId::of(b"logical crate"),
        disambiguator: ContentId::of(b"compatible rustc"),
    };
    let root = directory.path().join("snapshot");
    std::fs::create_dir(&root)?;
    std::fs::write(root.join("query-cache"), b"verified seed")?;
    let tree = sender.capture_tree(&root)?;
    let id = tree.id();
    let blob = BlobRef {
        id: ContentId::of(b"verified seed"),
        size: 13,
    };
    sender.remember_incremental(identity, sender.begin_incremental()?, tree)?;

    let worker = Publisher::Worker {
        peer: test_peer(2),
        job: 42,
    };
    let mut request = request()?;
    request.incremental = Some(identity);
    let NativeAdmission::Compile { ticket } =
        service.admit(None, request, worker, ActionMode::Reuse, BTreeMap::new())?
    else {
        bail!("expected native compilation")
    };
    assert!(run(service.open_incremental(ticket, worker)).is_err());
    service.inputs_staged(ticket, worker)?;
    for wrong in [
        Publisher::Client,
        Publisher::Worker {
            peer: test_peer(2),
            job: 43,
        },
        Publisher::Worker {
            peer: test_peer(3),
            job: 42,
        },
    ] {
        assert!(run(service.open_incremental(ticket, wrong)).is_err());
        assert!(run(service.incremental_predecessors(ticket, wrong)).is_err());
    }
    let read = run(service.open_incremental(ticket, worker))?.context("missing remote seed")?;
    assert_eq!(read.manifest.id()?, id);
    assert_eq!(
        service.authorize_blob_sources(read.ticket, worker, &[blob])?,
        vec![Some(test_peer(1))]
    );
    assert!(
        service
            .authorize_blob_sources(read.ticket, Publisher::Client, &[blob])
            .is_err()
    );
    assert!(
        service
            .authorize_blob_sources(read.ticket, worker, &[BlobRef { size: 14, ..blob }])
            .is_err()
    );
    assert!(
        service
            .request_inputs(read.ticket, worker, vec![blob])
            .is_err()
    );
    // Replacing a remote head cannot invalidate an active source lease.
    std::fs::write(root.join("query-cache"), b"new seed")?;
    let replacement = sender.capture_tree(&root)?;
    let replacement_id = replacement.id();
    sender.remember_incremental(identity, sender.begin_incremental()?, replacement)?;
    assert!(sender.lookup_tree(id)?.is_none());
    sender.collect_garbage(32)?;
    let replay = run(service.sessions.open_incremental(read.ticket, worker))?
        .context("lost seed reply must replay the original selection")?;
    assert_eq!(replay.ticket, read.ticket);
    assert_eq!(replay.manifest.id()?, id);
    // Owner leases pin the content closure, not the advisory index root.
    let source = sender
        .open_available_blob(blob)?
        .context("leased seed missing")?;
    let staged = receiver.stage_expected(blob, source)?;
    let imported = receiver.publish_tree_pinned(&read.manifest, vec![staged])?;
    receiver.remember_incremental(identity, receiver.begin_incremental()?, imported)?;
    let replica = receiver
        .incremental_announcement()?
        .context("missing replica announcement")?;
    assert_eq!(replica.successor.tree, id);
    assert_eq!(replica.predecessors, Vec::new());

    assert_eq!(
        receiver
            .incremental_seed(identity)?
            .context("missing imported head")?
            .id(),
        id
    );

    service.close(read.ticket, worker)?;
    // The next discovery sees the new remote head, not the superseded one.
    let read = run(service.open_incremental(ticket, worker))?.context("missing successor")?;
    assert_eq!(read.manifest.id()?, replacement_id);
    service.close(read.ticket, worker)?;
    service.fail(ticket, worker)?;
    let mut incompatible = self::request()?;
    let incompatible_identity = crate::IncrementalIdentity {
        disambiguator: ContentId::of(b"other rustc"),
        ..identity
    };
    incompatible.incremental = Some(incompatible_identity);
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        incompatible,
        worker,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected native compilation")
    };
    service.inputs_staged(ticket, worker)?;
    let absent = service.reserve_tree_delivery(ticket, worker, TreeDeliveryTarget::Incremental)?;
    assert!(run(service.sessions.open_incremental(absent, worker))?.is_none());
    // A formerly missing head becoming available cannot change the
    // response to a replay of the same selected reservation.
    let new_head = sender.capture_tree(&root)?;
    sender.remember_incremental(incompatible_identity, sender.begin_incremental()?, new_head)?;
    assert!(run(service.sessions.open_incremental(absent, worker))?.is_none());
    service.close_tree_delivery(absent, worker)?;
    let read = run(service.open_incremental(ticket, worker))?
        .context("new reservation did not discover the new head")?;
    assert_eq!(read.manifest.id()?, replacement_id);
    service.fail(ticket, worker)?;
    assert!(run(service.sessions.open_incremental(read.ticket, worker)).is_err());
    drop(service);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn incremental_supersession_retires_only_observed_peer_incarnations() -> Result<()> {
    use crate::{IncrementalHead, IncrementalIdentity, IncrementalSupersession};
    let directory = tempfile::tempdir()?;
    let service = service(directory.path())?;
    let producer = test_peer(2);
    let concurrent = test_peer(3);
    let receiver = NativeStore::open(&directory.path().join("receiver"))?;
    let other = NativeStore::open(&directory.path().join("concurrent"))?;
    service
        .transport
        .other_workers
        .lock()
        .map_err(|_| anyhow!("test routes poisoned"))?
        .extend([
            (producer, ingress_service(receiver.clone())?),
            (concurrent, ingress_service(other.clone())?),
        ]);
    let identity = IncrementalIdentity {
        family: ContentId::of(b"logical crate"),
        disambiguator: ContentId::of(b"rustc"),
    };
    let root = directory.path().join("session");
    std::fs::create_dir(&root)?;
    let retain = |store: &NativeStore, identity, bytes: &[u8]| -> Result<IncrementalHead> {
        std::fs::write(root.join("query-cache"), bytes)?;
        store.remember_incremental(
            identity,
            store.begin_incremental()?,
            store.capture_tree(&root)?,
        )?;
        store
            .incremental_head(identity.family)?
            .context("missing published head")
    };
    let first = retain(
        &service.worker,
        IncrementalIdentity {
            disambiguator: ContentId::of(b"older rustc"),
            ..identity
        },
        b"old compiler",
    )?;
    let racing = retain(&other, identity, b"racing")?;
    let worker = Publisher::Worker {
        peer: producer,
        job: 42,
    };
    let mut request = request()?;
    request.incremental = Some(identity);
    let NativeAdmission::Compile { ticket } =
        service.admit(None, request, worker, ActionMode::Reuse, BTreeMap::new())?
    else {
        bail!("expected native compilation")
    };
    assert!(run(service.incremental_predecessors(ticket, Publisher::Client)).is_err());
    let predecessors = run(service.incremental_predecessors(ticket, worker))?;
    assert_eq!(predecessors.len(), 2);
    assert!(
        predecessors
            .iter()
            .any(|previous| previous.worker == test_peer(1) && previous.head == first)
    );
    assert!(
        predecessors
            .iter()
            .any(|previous| previous.worker == concurrent && previous.head == racing)
    );

    let newer = retain(&other, identity, b"concurrent replacement")?;
    let successor = retain(&receiver, identity, b"new compiler")?;
    let notice = IncrementalSupersession {
        identity,
        successor,
        predecessors,
    };
    assert!(run(service.supersede_incremental(Publisher::Client, notice.clone())).is_err());
    let invalid = IncrementalSupersession {
        successor: IncrementalHead {
            generation: successor.generation + 1,
            ..successor
        },
        ..notice.clone()
    };
    assert_eq!(run(service.supersede_incremental(worker, invalid))?, 0);
    assert_eq!(
        service.worker.incremental_head(identity.family)?,
        Some(first)
    );
    assert_eq!(
        run(service.supersede_incremental(worker, notice.clone()))?,
        1
    );
    assert!(service.worker.incremental_head(identity.family)?.is_none());
    assert_eq!(other.incremental_head(identity.family)?, Some(newer));
    assert_eq!(receiver.incremental_head(identity.family)?, Some(successor));
    assert_eq!(run(service.supersede_incremental(worker, notice))?, 0);
    service.fail(ticket, worker)?;
    drop(service);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the same durable outbox and worker stores span offline delivery and scheduler restart"
)]
#[expect(
    clippy::significant_drop_tightening,
    reason = "into_restart_transport consumes the fixture and drops its scheduler before reopening the database"
)]
fn incremental_retirement_survives_offline_workers_and_scheduler_restart() -> Result<()> {
    use crate::IncrementalIdentity;
    let directory = tempfile::tempdir()?;
    let service = service(directory.path())?;
    let target = test_peer(2);
    let producer = test_peer(3);
    let predecessor_store = NativeStore::open(&directory.path().join("predecessor"))?;
    let successor_store = NativeStore::open(&directory.path().join("successor"))?;
    let predecessor_ingress = ingress_service(predecessor_store.clone())?;
    let successor_ingress = ingress_service(successor_store.clone())?;
    service
        .transport
        .other_workers
        .lock()
        .map_err(|_| anyhow!("test routes poisoned"))?
        .extend([
            (target, Arc::clone(&predecessor_ingress)),
            (producer, Arc::clone(&successor_ingress)),
        ]);
    let identity = IncrementalIdentity {
        family: ContentId::of(b"logical crate"),
        disambiguator: ContentId::of(b"rustc"),
    };
    let root = directory.path().join("session");
    std::fs::create_dir(&root)?;
    std::fs::write(root.join("query-cache"), b"previous")?;
    let previous = predecessor_store
        .publish_incremental(
            identity,
            predecessor_store.begin_incremental()?,
            predecessor_store.capture_tree(&root)?,
            Vec::new(),
        )?
        .context("missing predecessor announcement")?
        .successor;
    // The first worker reconnects before any successor exists. The scheduler
    // must learn the head even when the announcement has no predecessors.
    assert!(predecessor_store.has_incremental_announcements());
    run(service.reconcile_incremental(target, true))?;
    assert!(!predecessor_store.has_incremental_announcements());
    service
        .transport
        .other_workers
        .lock()
        .map_err(|_| anyhow!("test routes poisoned"))?
        .remove(&target);
    let producer_publisher = Publisher::Worker {
        peer: producer,
        job: 42,
    };
    let mut request = request()?;
    request.incremental = Some(identity);
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request,
        producer_publisher,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected native compilation")
    };
    let predecessors = run(service.incremental_predecessors(ticket, producer_publisher))?;
    assert_eq!(
        predecessors,
        vec![crate::IncrementalPredecessor {
            worker: target,
            head: previous
        }]
    );
    std::fs::write(root.join("query-cache"), b"replacement")?;
    let successor = successor_store
        .publish_incremental(
            identity,
            successor_store.begin_incremental()?,
            successor_store.capture_tree(&root)?,
            predecessors,
        )?
        .context("missing successor announcement")?
        .successor;
    // No push reaches the scheduler: the worker disconnects immediately
    // after its durable CAS transaction. The heartbeat must pull its outbox.
    let disconnected = service
        .transport
        .other_workers
        .lock()
        .map_err(|_| anyhow!("test routes poisoned"))?
        .remove(&producer)
        .context("missing producer route")?;
    run(service.reconcile_incremental(producer, true))?;
    assert!(successor_store.has_incremental_announcements());
    service
        .transport
        .other_workers
        .lock()
        .map_err(|_| anyhow!("test routes poisoned"))?
        .insert(producer, disconnected);
    // The target returns but its retirement RPC stalls. Its inability to
    // acknowledge cannot prevent the producer's durable announcement ACK.
    service
        .transport
        .other_workers
        .lock()
        .map_err(|_| anyhow!("test routes poisoned"))?
        .insert(target, Arc::clone(&predecessor_ingress));
    *service
        .transport
        .stalled_retirement
        .lock()
        .map_err(|_| anyhow!("test routes poisoned"))? = Some(target);
    run(service.reconcile_incremental(producer, true))?;
    *service
        .transport
        .stalled_retirement
        .lock()
        .map_err(|_| anyhow!("test routes poisoned"))? = None;
    assert!(!successor_store.has_incremental_announcements());
    assert_eq!(
        predecessor_store.incremental_head(identity.family)?,
        Some(previous)
    );
    service.fail(ticket, producer_publisher)?;
    // Close the scheduler database and open it again with the same worker
    // transport. The original notification and its source proof must persist.
    let (transport, worker_directory) = service.into_restart_transport();
    let restarted = test_sessions(&directory.path().join("catalog"), &transport)?;
    {
        let mut routes = transport
            .other_workers
            .lock()
            .map_err(|_| anyhow!("test routes poisoned"))?;
        routes.remove(&producer);
        routes.insert(target, predecessor_ingress);
    }
    run(restarted.reconcile_incremental(target, false))?;
    assert_eq!(
        predecessor_store.incremental_head(identity.family)?,
        Some(previous),
        "must keep predecessor until a successor can be verified"
    );
    transport
        .other_workers
        .lock()
        .map_err(|_| anyhow!("test routes poisoned"))?
        .insert(producer, successor_ingress);
    run(restarted.reconcile_incremental(target, false))?;
    assert!(
        predecessor_store
            .incremental_head(identity.family)?
            .is_none()
    );
    assert_eq!(
        successor_store.incremental_head(identity.family)?,
        Some(successor)
    );
    // The retirement was discharged; reconnecting repeatedly is harmless.
    run(restarted.reconcile_incremental(target, false))?;
    assert_eq!(
        successor_store.incremental_head(identity.family)?,
        Some(successor)
    );
    drop(restarted);
    drop(transport);
    drop(worker_directory);
    Ok(())
}

async fn publish_test_early_artifact(
    service: &TestService,
    ticket: Ticket,
    publisher: Publisher,
    receipt: &crate::wire::EarlyArtifactReceipt,
) -> Result<crate::TreeLease> {
    let tree = NativeStore::blob_retention_manifest(receipt.blob)?;
    let stage = service
        .worker
        .stage_expected(receipt.blob, &b"metadata"[..])?;
    let lease = service.worker.publish_tree_pinned(&tree, vec![stage])?;
    let mut undeclared = receipt.clone();
    undeclared.name = "not-declared".into();
    assert!(
        service
            .publish_early_artifact(ticket, publisher, undeclared)
            .await
            .is_err()
    );
    assert!(
        service
            .publish_early_artifact(ticket, publisher, receipt.clone())
            .await?
    );
    assert!(
        service
            .publish_early_artifact(ticket, publisher, receipt.clone())
            .await?
    );
    Ok(lease)
}

fn assert_retained_metadata(service: &TestService, blob: BlobRef) -> Result<()> {
    let (file, encoding) = service
        .worker
        .open_available_physical(blob)?
        .context("missing early content")?;
    let mut reader = crate::BlobReader::open(file, encoding)?;
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"metadata");
    Ok(())
}

#[tokio::test]
async fn early_artifact_is_retained_before_terminal_success_and_cannot_change() -> Result<()> {
    use crate::wire::EarlyArtifactReceipt;
    let temp = tempfile::tempdir()?;
    let service = service(temp.path())?;
    let owner = test_peer(3);
    let other = test_peer(2);
    let group = service.open_retention(owner)?;
    let other_group = service.open_retention(other)?;
    let mut request = request()?;
    request.early_outputs.insert("obj".into());
    let output = manifest(b"metadata");
    let blob = output.outputs["obj"].test_file_blob();
    let receipt = EarlyArtifactReceipt {
        name: "obj".into(),
        blob,
        mode: 0o644,
    };
    for success in [true, false] {
        let NativeAdmission::Compile { ticket } = service.admit(
            None,
            request.clone(),
            Publisher::Client,
            ActionMode::Refresh,
            BTreeMap::new(),
        )?
        else {
            bail!("expected compilation");
        };
        let publisher = delegate_input(&service, ticket, &request, owner, 42)?;
        let selection = BTreeSet::from(["obj".to_owned()]);
        assert!(
            service
                .retain_next_early_artifact(other_group, ticket, other, selection.clone())
                .await
                .is_err()
        );
        assert!(
            service
                .publish_early_artifact(ticket, Publisher::Client, receipt.clone())
                .await
                .is_err()
        );
        let waiting = {
            let service = Arc::clone(&service.sessions);
            let selection = selection.clone();
            tokio::spawn(async move {
                service
                    .retain_next_early_artifact(group, ticket, owner, selection)
                    .await
            })
        };
        // A claimed digest alone is not deliverable content.
        assert!(!waiting.is_finished());
        if success {
            assert!(
                service
                    .publish_early_artifact(ticket, publisher, receipt.clone())
                    .await
                    .is_err()
            );
        }
        let lease = publish_test_early_artifact(&service, ticket, publisher, &receipt).await?;
        let seen = tokio::time::timeout(Duration::from_secs(5), waiting).await???;
        assert_eq!(seen, Some(receipt.clone()));
        assert_eq!(service.status(ticket)?, NativeStatus::Compiling);
        drop(lease);
        assert_eq!(
            service.retained_sources(group, owner, &[blob])?,
            vec![test_peer(1)]
        );
        assert!(
            service
                .retained_sources(other_group, other, &[blob])
                .is_err()
        );
        assert!(
            service
                .begin(ticket, publisher, manifest(b"different"))
                .is_err()
        );
        if success {
            service.begin(ticket, publisher, output.clone())?;
            service.publish_worker(ticket, &output, &[(blob, b"metadata")])?;
            assert_eq!(service.commit(ticket, publisher)?, output);
        } else {
            service.fail(ticket, publisher)?;
            assert_eq!(service.status(ticket)?, NativeStatus::Failed);
        }
        service.close(ticket, Publisher::Client)?;
        assert_eq!(
            service.retained_sources(group, owner, &[blob])?,
            vec![test_peer(1)]
        );
        assert_retained_metadata(&service, blob)?;
    }
    service.close_retention(group, owner)?;
    service.close_retention(other_group, other)?;
    drop(service);
    Ok(())
}

fn runtime_execution_observation(
    name: &[u8],
    opened: u64,
) -> Result<crate::runtime_receipt::RuntimeObservation> {
    use crate::runtime_receipt::{ObservedPath, RuntimeObservation};
    let path = ObservedPath::new(name.to_vec())?;
    Ok(RuntimeObservation::Executed {
        path: path.clone(),
        image: path.clone(),
        chain: vec![path],
        interpreter: None,
        opened,
        kernel_entries: BTreeMap::new(),
    })
}

fn verify_final_observation_prefix(
    service: &NativeSessions,
    ticket: Ticket,
    publisher: Publisher,
    prefix: &crate::runtime_receipt::RuntimeReceipt,
) -> Result<()> {
    use crate::wire::{DependencyDemand, DependencyRequest};
    let mut final_receipt = prefix.clone();
    final_receipt.observations = vec![runtime_execution_observation(b"/different", 0)?];
    assert!(
        service
            .dependency_request(
                ticket,
                publisher,
                DependencyDemand {
                    sequence: 1,
                    request: DependencyRequest::Runtime(Box::new(final_receipt)),
                }
            )
            .is_err()
    );
    let mut final_receipt = prefix.clone();
    final_receipt
        .observations
        .push(runtime_execution_observation(b"/cc", 1)?);
    service.dependency_request(
        ticket,
        publisher,
        DependencyDemand {
            sequence: 1,
            request: DependencyRequest::Runtime(Box::new(final_receipt)),
        },
    )?;
    Ok(())
}

#[tokio::test]
async fn observed_early_artifacts_require_their_exact_runtime_prefix() -> Result<()> {
    use crate::{
        runtime_receipt::RuntimeReceipt,
        wire::{
            DependencyDecision, DependencyDemand, DependencyRequest, DependencyResolution,
            DependencySupply, EarlyArtifactProof, EarlyArtifactReceipt, RuntimeDependencies,
        },
    };
    let temp = tempfile::tempdir()?;
    let service = service(temp.path())?;
    let owner = test_peer(3);
    let group = service.open_retention(owner)?;
    let mut request = request()?;
    request.runtime_dependencies = RuntimeDependencies::Observe { max_attempts: 2 };
    request.early_outputs.insert("obj".into());
    let receipt = EarlyArtifactReceipt {
        name: "obj".into(),
        blob: manifest(b"metadata").outputs["obj"].test_file_blob(),
        mode: 0o644,
    };
    let prefix = RuntimeReceipt {
        observations: vec![runtime_execution_observation(b"/rustc", 0)?],
        private_mounts: BTreeMap::new(),
        incremental_guard: None,
    };
    for approved in [false, true] {
        let NativeAdmission::Compile { ticket } = service.admit(
            None,
            request.clone(),
            Publisher::Client,
            ActionMode::Refresh,
            BTreeMap::new(),
        )?
        else {
            bail!("expected compilation");
        };
        let publisher = delegate_input(&service, ticket, &request, owner, 43)?;
        service.inputs_staged(ticket, publisher)?;
        let demand = DependencyDemand {
            sequence: 0,
            request: DependencyRequest::EarlyArtifact(Box::new(EarlyArtifactProof {
                artifact: receipt.clone(),
                receipt: prefix.clone(),
            })),
        };
        service.dependency_request(ticket, publisher, demand.clone())?;
        assert!(
            service
                .publish_early_artifact(ticket, publisher, receipt.clone())
                .await
                .is_err()
        );
        service.dependency_supply(
            ticket,
            owner,
            DependencySupply {
                sequence: 0,
                resolution: DependencyResolution {
                    root: request.root.clone(),
                    outputs: BTreeMap::new(),
                    decision: DependencyDecision::EarlyArtifact { approved },
                },
                manifests: BTreeMap::new(),
            },
        )?;
        if approved {
            verify_approved_early_artifact(&service, ticket, publisher, owner, group, &receipt)
                .await?;
        } else {
            assert!(
                service
                    .publish_early_artifact(ticket, publisher, receipt.clone())
                    .await
                    .is_err()
            );
        }
        verify_final_observation_prefix(&service, ticket, publisher, &prefix)?;
        service.fail(ticket, publisher)?;
        service.close(ticket, Publisher::Client)?;
    }
    service.close_retention(group, owner)?;
    drop(service);
    Ok(())
}

async fn verify_approved_early_artifact(
    service: &TestService,
    ticket: Ticket,
    publisher: Publisher,
    owner: crate::PeerId,
    group: Ticket,
    receipt: &crate::wire::EarlyArtifactReceipt,
) -> Result<()> {
    let mut wrong = receipt.clone();
    wrong.mode = 0o600;
    assert!(
        service
            .publish_early_artifact(ticket, publisher, wrong)
            .await
            .is_err()
    );
    let lease = publish_test_early_artifact(service, ticket, publisher, receipt).await?;
    let retained = tokio::time::timeout(
        Duration::from_secs(5),
        service.retain_next_early_artifact(group, ticket, owner, BTreeSet::from(["obj".into()])),
    )
    .await??;
    assert_eq!(retained, Some(receipt.clone()));
    drop(lease);
    Ok(())
}

#[tokio::test]
async fn early_wait_finishes_without_notification_on_terminal_transition() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let service = service(temp.path())?;
    let owner = test_peer(3);
    let group = service.open_retention(owner)?;
    let mut request = request()?;
    request.early_outputs.insert("obj".into());
    for failure in [true, false] {
        let NativeAdmission::Compile { ticket } = service.admit(
            None,
            request.clone(),
            Publisher::Client,
            ActionMode::Refresh,
            BTreeMap::new(),
        )?
        else {
            bail!("expected compilation");
        };
        let publisher = delegate_input(&service, ticket, &request, owner, 43)?;
        let waiting = {
            let service = Arc::clone(&service.sessions);
            tokio::spawn(async move {
                service
                    .retain_next_early_artifact(
                        group,
                        ticket,
                        owner,
                        BTreeSet::from(["obj".to_owned()]),
                    )
                    .await
            })
        };
        tokio::task::yield_now().await;
        if failure {
            service.fail(ticket, publisher)?;
        } else {
            service.begin(ticket, publisher, manifest(b"final"))?;
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), waiting).await???,
            None
        );
        service.close(ticket, Publisher::Client)?;
    }
    service.close_retention(group, owner)?;
    drop(service);
    Ok(())
}

#[test]
fn live_link_discovers_once_and_separates_final_result_identity() -> Result<()> {
    dependency_publication(false, true)
}

#[test]
fn runtime_cold_retry_requires_a_retained_incremental_session() -> Result<()> {
    use crate::{
        BuildPath,
        runtime_receipt::{ObservedPath, RuntimeObservation, RuntimeReceipt},
        wire::{DependencyDecision, DependencyDemand, DependencyRequest, DependencyResolution},
    };
    let root = request()?.root;
    let path = ObservedPath::new(b"/rustc".to_vec())?;
    let mut receipt = RuntimeReceipt {
        incremental_guard: Some(ContentId::of(b"retained external dependencies")),
        private_mounts: BTreeMap::new(),
        observations: vec![RuntimeObservation::Executed {
            path: path.clone(),
            image: path.clone(),
            chain: vec![path],
            interpreter: None,
            opened: 0,
            kernel_entries: BTreeMap::new(),
        }],
    };
    assert!(receipt.validate().is_err());
    receipt.private_mounts.insert(
        BuildPath::new(crate::RUST_INCREMENTAL_DIRECTORY.as_bytes().to_vec())?,
        empty_root(),
    );
    receipt.validate()?;
    let demand = |receipt| DependencyDemand {
        sequence: 0,
        request: DependencyRequest::Runtime(Box::new(receipt)),
    };
    let resolution = DependencyResolution {
        root: root.clone(),
        outputs: BTreeMap::new(),
        decision: DependencyDecision::RetryCold,
    };
    resolution.validate(
        &demand(receipt.clone()),
        &root,
        root.id,
        &BTreeMap::new(),
        &BTreeMap::new(),
        true,
    )?;
    let guard = receipt.incremental_guard.context("missing proof")?;
    for (proof, valid) in [(guard, true), (ContentId::of(b"different proof"), false)] {
        let approval = DependencyResolution {
            root: root.clone(),
            outputs: BTreeMap::new(),
            decision: DependencyDecision::Verified {
                evidence: ContentId::of(b"verified result"),
                incremental_guard: proof,
                seed: Box::default(),
            },
        };
        assert_eq!(
            approval
                .validate(
                    &demand(receipt.clone()),
                    &root,
                    root.id,
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                    true,
                )
                .is_ok(),
            valid
        );
    }
    receipt.incremental_guard = None;
    assert!(
        resolution
            .validate(
                &demand(receipt),
                &root,
                root.id,
                &BTreeMap::new(),
                &BTreeMap::new(),
                true,
            )
            .is_err()
    );
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercise the complete seed authorization transaction"
)]
fn runtime_incremental_preflight_authorizes_only_matching_seed() -> Result<()> {
    use crate::{
        BuildPath,
        incremental::IncrementalIdentity,
        runtime_receipt::{ObservedPath, RuntimeObservation, RuntimeReceipt},
        wire::{
            DependencyDecision, DependencyDemand, DependencyDiscovery, DependencyRequest,
            DependencyResolution, DependencySupply, IncrementalProof, RuntimeDependencies,
            RuntimeReplay, RuntimeSeed,
        },
    };
    for (offer, reuse, retry_cold) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, true, true),
    ] {
        let dir = tempfile::tempdir()?;
        let service = service(dir.path())?;
        let sender = test_peer(3);
        let mut initial = request()?;
        initial.incremental = offer.then_some(IncrementalIdentity {
            family: ContentId::of(b"family"),
            disambiguator: ContentId::of(b"disambiguator"),
        });
        initial.runtime_dependencies = RuntimeDependencies::Observe { max_attempts: 2 };
        let NativeAdmission::Compile { ticket } = service.admit(
            None,
            initial.clone(),
            Publisher::Client,
            ActionMode::Reuse,
            BTreeMap::new(),
        )?
        else {
            bail!("expected observed compilation");
        };
        let worker = delegate_input(&service, ticket, &initial, sender, 43)?;
        service.inputs_staged(ticket, worker)?;
        let guard = ContentId::of(b"verified cold closure");
        let observation = |name: &[u8], incremental_guard| -> Result<RuntimeReceipt> {
            let path = ObservedPath::new(name.to_vec())?;
            Ok(RuntimeReceipt {
                incremental_guard,
                private_mounts: BTreeMap::from([(
                    BuildPath::new(crate::RUST_INCREMENTAL_DIRECTORY.as_bytes().to_vec())?,
                    empty_root(),
                )]),
                observations: vec![RuntimeObservation::Executed {
                    path: path.clone(),
                    image: path.clone(),
                    chain: vec![path],
                    interpreter: None,
                    opened: 0,
                    kernel_entries: BTreeMap::new(),
                }],
            })
        };
        let replay = RuntimeReplay {
            links: Vec::new(),
            seed: RuntimeSeed::default(),
            receipt: observation(b"/cold", None)?,
        };
        let prior = DependencyRequest::Preflight(offer.then(|| {
            Box::new(IncrementalProof {
                guard,
                replay: replay.clone(),
            })
        }));
        let runtime = |sequence, guard| -> Result<DependencyDemand> {
            Ok(DependencyDemand {
                sequence,
                request: DependencyRequest::Runtime(Box::new(observation(b"/actual", guard)?)),
            })
        };
        assert!(
            service
                .dependency_request(ticket, worker, runtime(0, Some(guard))?)
                .is_err()
        );
        let supply = |sequence, decision| -> Result<()> {
            let supply = DependencySupply {
                sequence,
                resolution: DependencyResolution {
                    root: initial.root.clone(),
                    outputs: BTreeMap::new(),
                    decision,
                },
                manifests: BTreeMap::new(),
            };
            let mut unexpected = supply.clone();
            unexpected.manifests.insert(initial.root.id, empty_root());
            assert!(
                service
                    .dependency_supply(ticket, sender, unexpected)
                    .is_err()
            );
            service.dependency_supply(ticket, sender, supply.clone())?;
            service.dependency_supply(ticket, sender, supply.clone())?;
            let mut unexpected = supply;
            unexpected.manifests.insert(initial.root.id, empty_root());
            assert!(
                service
                    .dependency_supply(ticket, sender, unexpected)
                    .is_err()
            );
            assert!(!service.inputs_staged(ticket, worker)?);
            Ok(())
        };
        service.dependency_request(
            ticket,
            worker,
            DependencyDemand {
                sequence: 0,
                request: prior.clone(),
            },
        )?;
        if !offer {
            assert!(supply(0, DependencyDecision::Preflight { reuse: true }).is_err());
        }
        supply(0, DependencyDecision::Preflight { reuse })?;
        assert!(
            service
                .begin(ticket, worker, manifest(b"premature"))
                .is_err()
        );
        assert!(
            service
                .dependency_request(ticket, worker, runtime(1, Some(ContentId::of(b"wrong")))?)
                .is_err()
        );
        let mut requests = vec![prior];
        let final_demand = if retry_cold {
            let warm = runtime(1, Some(guard))?;
            service.dependency_request(ticket, worker, warm.clone())?;
            supply(1, DependencyDecision::RetryCold)?;
            requests.push(warm.request);
            assert!(
                service
                    .dependency_request(ticket, worker, runtime(2, Some(guard))?)
                    .is_err()
            );
            runtime(2, None)?
        } else if reuse {
            runtime(1, Some(guard))?
        } else {
            assert!(
                service
                    .dependency_request(ticket, worker, runtime(1, Some(guard))?)
                    .is_err()
            );
            runtime(1, None)?
        };
        service.dependency_request(ticket, worker, final_demand.clone())?;
        supply(
            final_demand.sequence,
            DependencyDecision::Verified {
                evidence: ContentId::of(b"verified result"),
                incremental_guard: guard,
                seed: Box::default(),
            },
        )?;
        service.fail(ticket, worker)?;
        assert!(
            service
                .dependency_request(ticket, worker, final_demand.clone())
                .is_err()
        );
        requests.push(final_demand.request);
        drop(service);
        let discovery = DependencyDiscovery::from_execution(
            requests,
            &initial.root,
            None,
            Some(crate::wire::RuntimeSeed::default()),
            |id| {
                ensure!(id == initial.root.id, "unexpected manifest");
                // No runtime extension layers in this fixture.
                bail!("unexpected manifest request")
            },
        )?;
        let DependencyDiscovery::Runtime(published) = discovery else {
            bail!("expected runtime discovery");
        };
        if reuse && !retry_cold {
            assert_eq!(
                *published, replay,
                "warm publication lost the complete cold proof"
            );
        } else {
            assert_eq!(published.receipt, observation(b"/actual", None)?);
        }
    }
    Ok(())
}

#[test]
fn runtime_publication_requires_a_complete_attempt_at_one_root() -> Result<()> {
    dependency_publication(true, true)
}

#[test]
fn runtime_output_only_link_preserves_staging_and_final_identity() -> Result<()> {
    dependency_publication(true, false)
}

#[test]
fn live_link_refinement_is_only_allowed_for_observed_runtime_layers() -> Result<()> {
    use crate::{
        BuildPath, CommandSpec, TreeLayer, TreeLayerKind,
        wire::{
            DependencyDecision, DependencyDemand, DependencyRequest, DependencyResolution,
            LinkRequest,
        },
    };
    let mut previous = request()?.root;
    let layer = TreeLayer {
        tree: TreeId([11; 32]),
        kind: TreeLayerKind::RuntimeContent,
        source: None,
        destination: None,
    };
    previous.recipe.layers.push(layer);
    let command = CommandSpec {
        argv0: None,
        executable: BuildPath::new(b"/cc".to_vec())?,
        arguments: vec![b"object.o".to_vec()],
        cwd: BuildPath::new(b"/".to_vec())?,
        environment: BTreeMap::new(),
        stdin: None,
        umask: 0o022,
        address_space: crate::AddressSpaceLayout::Inherited,
    };
    let demand = DependencyDemand {
        sequence: 1,
        request: DependencyRequest::Link(Box::new(LinkRequest {
            arguments: command.arguments.clone(),
            cwd: command.cwd.clone(),
            environment: BTreeMap::new(),
            responses: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            existing_paths: BTreeMap::new(),
        })),
    };
    let mut next = previous.clone();
    next.recipe
        .layers
        .last_mut()
        .context("missing speculative layer")?
        .tree = TreeId([12; 32]);
    next.id = TreeId([13; 32]);
    let mut resolution = DependencyResolution {
        root: next,
        outputs: BTreeMap::new(),
        decision: DependencyDecision::Link(Box::new(command)),
    };
    let empty = BTreeMap::new();
    assert!(
        resolution
            .validate(&demand, &previous, previous.id, &empty, &empty, true)
            .is_ok()
    );
    assert!(
        resolution
            .validate(&demand, &previous, previous.id, &empty, &empty, false)
            .is_err()
    );
    resolution.root.recipe.layers[0].tree = TreeId([14; 32]);
    assert!(
        resolution
            .validate(&demand, &previous, previous.id, &empty, &empty, true)
            .is_err()
    );
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercise one complete scheduler refinement transaction"
)]
fn runtime_refinement_releases_removed_tree_authority() -> Result<()> {
    use crate::{
        BuildPath, CommandSpec, TreeLayer, TreeLayerKind, TreePath,
        runtime_receipt::{ObservedPath, RuntimeObservation, RuntimeReceipt},
        wire::{
            DependencyDecision, DependencyDemand, DependencyDiscovery, DependencyRequest,
            DependencyResolution, DependencySupply, LinkContinuation, LinkRequest,
            RuntimeDependencies,
        },
    };
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let sender = test_peer(3);
    let mut initial = request()?;
    initial.runtime_dependencies = RuntimeDependencies::Observe { max_attempts: 3 };
    initial.late_link = Some(LinkContinuation {
        control: BuildPath::new(b"/relay".to_vec())?,
        relay_arguments: vec![b"-Clinker=/relay/cc".to_vec()],
        max_requests: 1,
    });
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        initial.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected discovery compilation")
    };
    let worker = delegate_input(&service, ticket, &initial, sender, 43)?;
    service.inputs_staged(ticket, worker)?;
    let speculative = input_tree(&[("unused", b"counterfactual")])?;
    let retained = input_tree(&[("selected", b"actual")])?;
    let base = empty_root();
    let packages = BTreeMap::from([
        (base.id()?, &base),
        (speculative.id()?, &speculative),
        (retained.id()?, &retained),
    ]);
    let root = |trees: &[TreeId]| -> Result<ExecutionRoot> {
        let mut recipe = initial.root.recipe.clone();
        recipe.layers.extend(trees.iter().map(|&tree| TreeLayer {
            tree,
            kind: TreeLayerKind::RuntimeContent,
            source: None,
            destination: None,
        }));
        Ok(ExecutionRoot {
            id: recipe.compose(&packages)?.id()?,
            recipe,
        })
    };
    let provisional = root(&[speculative.id()?])?;
    let expanded = root(&[speculative.id()?, retained.id()?])?;
    let refined = root(&[retained.id()?])?;
    let evidence = ContentId::of(b"verified");
    let mut requests = Vec::new();
    let mut submit = |request: DependencyRequest,
                      decision: DependencyDecision,
                      root: &ExecutionRoot,
                      manifests: BTreeMap<TreeId, TreeManifest>|
     -> Result<()> {
        let sequence = u32::try_from(requests.len())?;
        service.dependency_request(
            ticket,
            worker,
            DependencyDemand {
                sequence,
                request: request.clone(),
            },
        )?;
        let new_inputs = !manifests.is_empty();
        let supply = DependencySupply {
            sequence,
            resolution: DependencyResolution {
                root: root.clone(),
                outputs: BTreeMap::new(),
                decision,
            },
            manifests,
        };
        if new_inputs {
            let mut invalid = supply.clone();
            for manifest in invalid.manifests.values_mut() {
                *manifest = empty_root();
            }
            assert!(service.dependency_supply(ticket, sender, invalid).is_err());
        }
        service.dependency_supply(ticket, sender, supply.clone())?;
        service.dependency_supply(ticket, sender, supply)?;
        if root.id == refined.id {
            // The retained tree is already staged; neither it nor the
            // removed speculative tree may request another delivery.
            assert!(service.open_tree(retained.id()?, worker, ticket).is_err());
            let session = service.get(ticket)?;
            let state = NativeSessions::lock(&session)?;
            let Phase::Pending(action) = &state.phase else {
                bail!("expected pending refinement");
            };
            assert!(action.inputs.contains_key(&retained.id()?));
            assert!(!action.inputs.contains_key(&speculative.id()?));
            assert!(!action.request.input_trees.contains(&speculative.id()?));
            drop(state);
            assert!(
                service
                    .open_tree(speculative.id()?, worker, ticket)
                    .is_err()
            );
        }
        assert_eq!(service.inputs_staged(ticket, worker)?, new_inputs);
        requests.push(request);
        Ok(())
    };
    let link = |name: &[u8]| -> Result<(DependencyRequest, DependencyDecision)> {
        let request = LinkRequest {
            arguments: vec![name.to_vec()],
            cwd: BuildPath::new(b"/".to_vec())?,
            environment: BTreeMap::new(),
            responses: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            existing_paths: BTreeMap::new(),
        };
        let command = CommandSpec {
            address_space: crate::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: BuildPath::new(b"/cc".to_vec())?,
            arguments: request.arguments.clone(),
            cwd: request.cwd.clone(),
            environment: BTreeMap::new(),
            stdin: None,
            umask: 0o022,
        };
        Ok((
            DependencyRequest::Link(Box::new(request)),
            DependencyDecision::Link(Box::new(command)),
        ))
    };
    let observation = |number: u32| -> Result<DependencyRequest> {
        let path = ObservedPath::new(format!("/attempt-{number}").into_bytes())?;
        Ok(DependencyRequest::Runtime(Box::new(RuntimeReceipt {
            incremental_guard: None,
            private_mounts: BTreeMap::new(),
            observations: vec![RuntimeObservation::Executed {
                path: path.clone(),
                image: path.clone(),
                chain: vec![path],
                interpreter: None,
                opened: 0,
                kernel_entries: BTreeMap::new(),
            }],
        })))
    };
    let (request, decision) = link(b"unused")?;
    submit(
        request,
        decision,
        &provisional,
        BTreeMap::from([(speculative.id()?, speculative.clone())]),
    )?;
    submit(
        observation(0)?,
        DependencyDecision::Retry,
        &expanded,
        BTreeMap::from([(retained.id()?, retained.clone())]),
    )?;
    let (request, decision) = link(b"selected")?;
    submit(request, decision, &refined, BTreeMap::new())?;
    submit(
        observation(1)?,
        DependencyDecision::Retry,
        &refined,
        BTreeMap::new(),
    )?;
    let (request, decision) = link(b"selected")?;
    submit(request, decision, &refined, BTreeMap::new())?;
    let seed = crate::wire::RuntimeSeed::from_root(&refined, |id| {
        packages.get(&id).copied().context("missing test manifest")
    })?;
    submit(
        observation(2)?,
        DependencyDecision::Verified {
            evidence,
            incremental_guard: evidence,
            seed: Box::new(seed.clone()),
        },
        &refined,
        BTreeMap::new(),
    )?;
    let discovery =
        DependencyDiscovery::from_execution(requests, &refined, None, Some(seed), |id| {
            packages.get(&id).copied().context("missing test manifest")
        })?;
    let DependencyDiscovery::Runtime(replay) = &discovery else {
        bail!("missing final runtime receipt")
    };
    assert_eq!(
        replay.seed.content,
        BTreeSet::from([TreePath::new(b"selected".to_vec())?])
    );
    assert!(replay.seed.membership.is_empty());
    assert_eq!(replay.links.len(), 1);
    assert_eq!(replay.links[0].arguments, [b"selected".to_vec()]);
    assert!(
        matches!(&replay.receipt.observations[0], RuntimeObservation::Executed { path, .. } if path.as_bytes() == b"/attempt-2")
    );
    service.dependency_begin(ticket, worker, &discovery.manifest()?)?;
    drop(service);
    Ok(())
}

#[test]
fn same_digest_recipe_refinement_is_validated_without_reopening_staging() -> Result<()> {
    use crate::{
        TreeLayer, TreeLayerKind,
        wire::{
            DependencyDecision, DependencyDemand, DependencyRequest, DependencyResolution,
            DependencySupply, RuntimeDependencies,
        },
    };
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let sender = test_peer(3);
    let mut initial = request()?;
    initial.runtime_dependencies = RuntimeDependencies::Observe { max_attempts: 2 };
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        initial.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected observed compilation");
    };
    let worker = delegate_input(&service, ticket, &initial, sender, 43)?;
    assert!(service.inputs_staged(ticket, worker)?);
    let demand = DependencyDemand {
        sequence: 0,
        request: DependencyRequest::Preflight(None),
    };
    service.dependency_request(ticket, worker, demand.clone())?;
    let extra = input_tree(&[("new", b"new content")])?;
    let extra_id = extra.id()?;
    let supply = |tree, manifests| {
        let mut root = initial.root.clone();
        root.recipe.layers.push(TreeLayer {
            tree,
            kind: TreeLayerKind::RuntimeContent,
            source: None,
            destination: None,
        });
        DependencySupply {
            sequence: 0,
            resolution: DependencyResolution {
                root,
                outputs: BTreeMap::new(),
                decision: DependencyDecision::Preflight { reuse: false },
            },
            manifests,
        }
    };
    // Same declared digest, but composition would produce new content.
    assert!(
        service
            .dependency_supply(
                ticket,
                sender,
                supply(extra_id, BTreeMap::from([(extra_id, extra.clone())]))
            )
            .is_err()
    );
    // Evict the idle catalog entry while the action still owns the verified
    // manifest; a recipe-only refinement must keep using that live input.
    {
        let mut catalog = service
            .sessions
            .manifests
            .lock()
            .map_err(|_| anyhow::anyhow!("manifest catalog poisoned"))?;
        catalog.remember(extra_id, InputManifest::new(extra)?, 1, 1);
        assert!(!catalog.entries.contains_key(&initial.root.id));
        drop(catalog);
    }
    let valid = supply(initial.root.id, BTreeMap::new());
    service.dependency_supply(ticket, sender, valid.clone())?;
    service.dependency_supply(ticket, sender, valid.clone())?;
    assert!(!service.inputs_staged(ticket, worker)?);
    assert_eq!(
        service.dependency_request(ticket, worker, demand)?,
        Some(valid.resolution.clone())
    );
    let session = service.get(ticket)?;
    let state = NativeSessions::lock(&session)?;
    let Phase::Pending(action) = &state.phase else {
        bail!("expected pending refinement");
    };
    assert_eq!(action.request.root, valid.resolution.root);
    assert_eq!(action.request.input_trees, initial.input_trees);
    drop(state);
    service.fail(ticket, worker)?;
    assert!(service.dependency_supply(ticket, sender, valid).is_err());
    drop(service);
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercise inode refinement through the live scheduler trust boundary"
)]
fn dependency_refinement_preserves_immutable_inode_partition() -> Result<()> {
    use crate::{
        TreeLayer, TreeLayerKind, TreePath,
        runtime_receipt::{ObservedPath, RuntimeObservation, RuntimeReceipt},
        wire::{
            DependencyDecision, DependencyDemand, DependencyRequest, DependencyResolution,
            DependencySupply, RuntimeDependencies,
        },
    };
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let sender = test_peer(3);
    let base = input_tree(&[("x", b"same"), ("y", b"same"), ("z", b"same")])?;
    let alias = input_tree(&[("a", b"same")])?;
    let (base_id, alias_id) = (base.id()?, alias.id()?);
    let packages = BTreeMap::from([(base_id, &base), (alias_id, &alias)]);
    let path = |name: &[u8]| TreePath::new(name.to_vec());
    let root = |recipe: TreeRecipe| -> Result<ExecutionRoot> {
        Ok(ExecutionRoot {
            id: recipe.compose(&packages)?.id()?,
            recipe,
        })
    };
    let mut recipe = TreeRecipe::union(base.root, [base_id]);
    recipe.hardlinks.insert((path(b"x")?, path(b"z")?));
    let mut initial = request()?;
    initial.runtime_dependencies = RuntimeDependencies::Observe { max_attempts: 2 };
    initial.root = root(recipe.clone())?;
    initial.input_trees = BTreeSet::from([base_id]);
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        initial.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::from([(base_id, base.clone())]),
    )?
    else {
        bail!("expected observed compilation");
    };
    let worker = delegate_input(&service, ticket, &initial, sender, 43)?;
    assert!(service.inputs_staged(ticket, worker)?);
    service.dependency_request(
        ticket,
        worker,
        DependencyDemand {
            sequence: 0,
            request: DependencyRequest::Preflight(None),
        },
    )?;
    recipe.layers.push(TreeLayer {
        tree: alias_id,
        kind: TreeLayerKind::RuntimeContent,
        source: None,
        destination: None,
    });
    let ax = (path(b"a")?, path(b"x")?);
    let az = (path(b"a")?, path(b"z")?);
    let ay = (path(b"a")?, path(b"y")?);
    let supply = |recipe| -> Result<DependencySupply> {
        Ok(DependencySupply {
            sequence: 0,
            resolution: DependencyResolution {
                root: root(recipe)?,
                outputs: BTreeMap::new(),
                decision: DependencyDecision::Preflight { reuse: false },
            },
            manifests: BTreeMap::from([(alias_id, alias.clone())]),
        })
    };
    // These recipes have correct composed digests but invalid immutable
    // equivalences: splitting the admitted x/z inode or merging in y.
    recipe.hardlinks = BTreeSet::from([ax.clone()]);
    assert!(
        service
            .dependency_supply(ticket, sender, supply(recipe.clone())?)
            .is_err()
    );
    recipe.hardlinks = BTreeSet::from([ax.clone(), az.clone(), ay]);
    assert!(
        service
            .dependency_supply(ticket, sender, supply(recipe.clone())?)
            .is_err()
    );
    recipe.hardlinks = BTreeSet::from([ax, az]);
    let valid = supply(recipe)?;
    service.dependency_supply(ticket, sender, valid)?;
    assert!(service.inputs_staged(ticket, worker)?);
    let observed = ObservedPath::new(b"/compiler".to_vec())?;
    service.dependency_request(
        ticket,
        worker,
        DependencyDemand {
            sequence: 1,
            request: DependencyRequest::Runtime(Box::new(RuntimeReceipt {
                incremental_guard: None,
                private_mounts: BTreeMap::new(),
                observations: vec![RuntimeObservation::Executed {
                    path: observed.clone(),
                    image: observed.clone(),
                    chain: vec![observed],
                    interpreter: None,
                    opened: 0,
                    kernel_entries: BTreeMap::new(),
                }],
            })),
        },
    )?;
    let removal = DependencySupply {
        sequence: 1,
        resolution: DependencyResolution {
            root: initial.root.clone(),
            outputs: BTreeMap::new(),
            decision: DependencyDecision::Retry,
        },
        manifests: BTreeMap::new(),
    };
    // A competing catalog owner evicts the idle input cache. The pending
    // action must still be able to validate and retain its original inode
    // partition, and discard the discovered alias without restaging.
    let eviction = InputManifest::new(empty_root())?;
    let eviction_id = eviction.id();
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| -> Result<()> {
        let evictor = scope.spawn(|| -> Result<()> {
            barrier.wait();
            for _ in 0..16 {
                let mut catalog = service
                    .sessions
                    .manifests
                    .lock()
                    .map_err(|_| anyhow::anyhow!("manifest catalog poisoned"))?;
                catalog.remember(eviction_id, Arc::clone(&eviction), 1, 1);
            }
            Ok(())
        });
        barrier.wait();
        service.dependency_supply(ticket, sender, removal)?;
        evictor
            .join()
            .map_err(|_| anyhow::anyhow!("manifest eviction thread panicked"))??;
        Ok(())
    })?;
    assert!(!service.inputs_staged(ticket, worker)?);
    let session = service.get(ticket)?;
    drop(service);
    let state = NativeSessions::lock(&session)?;
    let Phase::Pending(action) = &state.phase else {
        bail!("expected pending refinement");
    };
    assert_eq!(action.request.root, initial.root);
    assert_eq!(action.request.input_trees, BTreeSet::from([base_id]));
    assert!(!action.inputs.contains_key(&alias_id));
    drop(state);
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "exercise one complete scheduler discovery and publication transaction"
)]
fn dependency_publication(observed: bool, add_tree: bool) -> Result<()> {
    use crate::wire::{DependencyDecision, DependencyRequest};
    use crate::{
        BuildPath, CommandSpec,
        wire::{
            DependencyDemand, DependencyDiscovery, DependencyResolution, DependencySupply,
            LinkContinuation, LinkProbe, LinkProbeKind, LinkProbeOutcome, LinkRequest,
            LinkResponse, LinkResponseSnapshot,
        },
    };
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let sender = test_peer(3);
    let mut initial = request()?;
    initial.late_link = Some(LinkContinuation {
        control: BuildPath::new(b"/relay".to_vec())?,
        relay_arguments: vec![b"-Clinker=/relay/cc".to_vec()],
        max_requests: 2,
    });
    if observed {
        initial.runtime_dependencies =
            crate::wire::RuntimeDependencies::Observe { max_attempts: 2 };
    }
    let initial_key = initial.action_fingerprint()?;
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        initial.clone(),
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected discovery compilation")
    };
    let worker = delegate_input(&service, ticket, &initial, sender, 42)?;
    let request = LinkRequest {
        arguments: vec![b"/tmp/generated.o".to_vec()],
        cwd: BuildPath::new(b"/".to_vec())?,
        environment: BTreeMap::new(),
        responses: BTreeMap::new(),
        snapshots: BTreeMap::new(),
        existing_paths: BTreeMap::new(),
    };
    let demand = DependencyDemand {
        sequence: 0,
        request: DependencyRequest::Link(Box::new(request.clone())),
    };
    assert!(
        service
            .dependency_request(ticket, worker, demand.clone())
            .is_err()
    );
    run(async {
        use std::{future::poll_fn, task::Poll};
        let watch = InputWatch::new(ticket);
        let mut staging = Box::pin(service.wait_input(watch, sender));
        poll_fn(|cx| {
            assert!(staging.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        service.inputs_staged(ticket, worker)?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), staging).await??,
            InputPoll::InitialStagingComplete
        );
        let mut waiting = Box::pin(service.wait_input(
            InputWatch {
                initial_staging_seen: true,
                ..watch
            },
            sender,
        ));
        poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(
            service.dependency_request(ticket, worker, demand.clone())?,
            None
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), waiting).await??,
            InputPoll::Dependency(Box::new(demand.clone()))
        );
        Ok::<_, anyhow::Error>(())
    })?;
    let response_probe = LinkProbe {
        path: crate::runtime_receipt::ObservedPath::new(b"/tmp/nested.rsp".to_vec())?,
        kind: LinkProbeKind::Contents,
    };
    let object_probe = LinkProbe {
        path: crate::runtime_receipt::ObservedPath::new(b"/tmp/generated.o".to_vec())?,
        kind: LinkProbeKind::RegularFile,
    };
    let probes = std::collections::BTreeSet::from([response_probe.clone(), object_probe.clone()]);
    let snapshot_decision = DependencyResolution {
        root: initial.root.clone(),
        outputs: BTreeMap::new(),
        decision: DependencyDecision::LinkSnapshot(probes),
    };
    service.dependency_supply(
        ticket,
        sender,
        DependencySupply {
            sequence: 0,
            resolution: snapshot_decision.clone(),
            manifests: BTreeMap::new(),
        },
    )?;
    assert_eq!(
        service.dependency_request(ticket, worker, demand.clone())?,
        Some(snapshot_decision.clone())
    );
    let response = LinkProbeOutcome::Present(LinkResponseSnapshot {
        resolved: BuildPath::new(b"/tmp/nested.rsp".to_vec())?,
        modified_input: false,
        bytes: Some(b"-lselected".to_vec()),
    });
    let object = LinkProbeOutcome::Present(LinkResponseSnapshot {
        resolved: BuildPath::new(b"/tmp/generated.o".to_vec())?,
        modified_input: false,
        bytes: None,
    });
    let invocation = request.invocation_id()?;
    let next = |snapshots| DependencyDemand {
        sequence: 1,
        request: DependencyRequest::LinkResponse(Box::new(LinkResponse {
            invocation,
            snapshots,
        })),
    };
    // Omitted, additional or mismatched operands cannot advance the sequence.
    assert!(
        service
            .dependency_request(
                ticket,
                worker,
                next(BTreeMap::from([(response_probe.clone(), response.clone())]))
            )
            .is_err()
    );
    let unexpected = LinkProbe {
        path: crate::runtime_receipt::ObservedPath::new(b"/tmp/unrequested".to_vec())?,
        kind: LinkProbeKind::RegularFile,
    };
    assert!(
        service
            .dependency_request(
                ticket,
                worker,
                next(BTreeMap::from([
                    (response_probe.clone(), response.clone()),
                    (unexpected.clone(), LinkProbeOutcome::Missing),
                ]))
            )
            .is_err()
    );
    assert!(
        service
            .dependency_request(
                ticket,
                worker,
                next(BTreeMap::from([
                    (response_probe.clone(), response.clone()),
                    (object_probe.clone(), object.clone()),
                    (unexpected, LinkProbeOutcome::Missing),
                ]))
            )
            .is_err()
    );
    assert!(
        service
            .dependency_request(
                ticket,
                worker,
                DependencyDemand {
                    sequence: 1,
                    request: demand.request.clone()
                }
            )
            .is_err()
    );
    let answer_demand = next(BTreeMap::from([
        (response_probe, response),
        (object_probe, object),
    ]));
    assert_eq!(
        service.dependency_request(ticket, worker, answer_demand.clone())?,
        None
    );
    assert!(
        service
            .dependency_supply(
                ticket,
                sender,
                DependencySupply {
                    sequence: 1,
                    resolution: snapshot_decision,
                    manifests: BTreeMap::new(),
                }
            )
            .is_err(),
        "answered probes cannot be requested again"
    );

    let extension = input_tree(&[("lib.a", b"link dependency")])?;
    let extension_id = extension.id()?;
    let base = empty_root();
    let mut recipe = initial.root.recipe.clone();
    if add_tree {
        recipe
            .layers
            .extend(TreeRecipe::union(base.root, [extension_id]).layers);
        if observed {
            recipe.layers[1].kind = crate::TreeLayerKind::RuntimeContent;
        }
    }
    let root = ExecutionRoot {
        id: recipe
            .compose(&BTreeMap::from([
                (base.id()?, &base),
                (extension_id, &extension),
            ]))?
            .id()?,
        recipe,
    };
    let companion_path = BuildPath::new(b"/out/link.map".to_vec())?;
    let companion_name = crate::wire::link_output_name(&companion_path);
    let link_outputs = if observed {
        BTreeMap::from([(
            companion_name.clone(),
            crate::OutputSpec {
                path: companion_path,
                required: true,
                kind: crate::OutputKind::File,
            },
        )])
    } else {
        BTreeMap::new()
    };
    let resolution = DependencyResolution {
        root: root.clone(),
        outputs: link_outputs.clone(),
        decision: DependencyDecision::Link(Box::new(CommandSpec {
            address_space: crate::AddressSpaceLayout::Inherited,
            argv0: None,
            executable: BuildPath::new(b"/cc".to_vec())?,
            arguments: request.arguments,
            cwd: request.cwd,
            environment: BTreeMap::new(),
            stdin: None,
            umask: 0o022,
        })),
    };
    let supply = DependencySupply {
        sequence: 1,
        resolution: resolution.clone(),
        manifests: if add_tree {
            BTreeMap::from([(extension_id, extension.clone())])
        } else {
            BTreeMap::new()
        },
    };
    assert!(
        service
            .dependency_supply(ticket, test_peer(4), supply.clone())
            .is_err()
    );
    run(async {
        use std::{future::poll_fn, task::Poll};
        let mut waiting = Box::pin(service.wait_dependency(ticket, worker, answer_demand.sequence));
        poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(
            service
                .wait_dependency(ticket, Publisher::Client, answer_demand.sequence)
                .await
                .is_err()
        );
        service.dependency_supply(ticket, sender, supply.clone())?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), waiting).await??,
            resolution
        );
        assert_eq!(
            service
                .wait_dependency(ticket, worker, answer_demand.sequence)
                .await?,
            resolution
        );
        Ok::<_, anyhow::Error>(())
    })?;
    service.dependency_supply(ticket, sender, supply)?;
    assert_eq!(
        service.dependency_request(ticket, worker, answer_demand.clone())?,
        Some(resolution)
    );
    if add_tree {
        let tree_read = service.open_tree(extension_id, worker, ticket)?;
        service.close(tree_read.ticket, worker)?;
    } else {
        assert!(service.open_tree(extension_id, worker, ticket).is_err());
    }
    let output = manifest(b"object");
    assert!(service.begin(ticket, worker, output.clone()).is_err());
    assert_eq!(service.inputs_staged(ticket, worker)?, add_tree);
    let mut requests = vec![demand.request, answer_demand.request];
    let seed = observed
        .then(|| {
            crate::wire::RuntimeSeed::from_root(&root, |id| {
                ensure!(id == extension_id, "unexpected runtime seed input");
                Ok(&extension)
            })
        })
        .transpose()?;
    let evidence = if let Some(seed) = &seed {
        Some(approve_runtime_attempt(
            &service,
            (ticket, worker, sender),
            &root,
            &link_outputs,
            &mut requests,
            seed,
        )?)
    } else {
        None
    };
    let discovery = DependencyDiscovery::from_execution(requests, &root, None, seed, |id| {
        ensure!(id == extension_id, "unexpected runtime seed input");
        Ok(&extension)
    })?;
    let discovery_receipt = discovery.manifest()?;
    assert!(service.dependency_begin(ticket, worker, &output).is_err());
    service.dependency_begin(ticket, worker, &discovery_receipt)?;
    let mut resolved = initial.clone();
    resolved.replace_link_outputs(&BTreeMap::new(), &link_outputs)?;
    let mut resolved = resolved.resolved_dependencies(evidence)?;
    let mut output = output;
    if observed {
        assert!(service.begin(ticket, worker, output.clone()).is_err());
        let companion = output.outputs["obj"].clone();
        output.outputs.insert(companion_name, companion);
    }
    resolved.root = root;
    if add_tree {
        resolved.input_trees.insert(extension_id);
    }
    let final_key = resolved.action_fingerprint()?;
    assert_ne!(initial_key.key()?, final_key.key()?);
    let result_blob = service.worker.stage(&b"object"[..])?;
    let _result_pin = service.worker.publish_pinned(
        &final_key,
        &output,
        vec![result_blob],
        ActionMode::Refresh,
    )?;
    service.begin(ticket, worker, output.clone())?;
    assert_eq!(
        service.status_with_preview(ticket, true)?,
        NativeStatus::Compiling
    );
    assert_eq!(service.commit(ticket, worker)?, output);
    // Metadata candidates and exact lookup misses must leave this single
    // reservation inert. Neither the replay nor a cold candidate is a
    // result-body lease; the same ticket eventually owns the exact hit.
    let reader = test_peer(3);
    let replay_ticket = service.open_admission(reader)?;
    let candidate = run(service.sessions.admit(
        replay_ticket,
        reader,
        None,
        initial,
        ActionMode::Reuse.into(),
        BTreeMap::new(),
    ))?;
    let NativeAdmission::Discovery { bytes, .. } = candidate.into_reply() else {
        bail!("expected scheduler-owned replay metadata");
    };
    assert_eq!(bytes, discovery.encode()?);
    let discovery_key =
        DependencyDiscovery::fingerprint(initial_key.key()?, discovery_receipt.id()?).key()?;
    assert!(service.worker.lookup(discovery_key)?.is_none());
    let mut missing = resolved.clone();
    missing.fingerprint.components.insert(
        "test/different-candidate".into(),
        ContentId::of(b"different exact candidate"),
    );
    let mut lookup: crate::wire::AdmissionPolicy = ActionMode::Reuse.into();
    lookup.lookup_only = true;
    for _ in 0..2 {
        let reply = run(service.sessions.admit(
            replay_ticket,
            reader,
            None,
            missing.clone(),
            lookup.clone(),
            BTreeMap::new(),
        ))?;
        assert_eq!(reply.reply(), &NativeAdmission::LookupMiss);
    }
    let reply = run(service.sessions.admit(
        replay_ticket,
        reader,
        None,
        resolved,
        lookup,
        BTreeMap::new(),
    ))?;
    let NativeAdmission::Hit { ticket, manifest } = reply.into_reply() else {
        bail!("expected independently cached final result");
    };
    assert_eq!(ticket, replay_ticket);
    assert_eq!(manifest, output);
    service.cancel_admission(ticket, reader)?;
    drop(service);
    Ok(())
}

fn approve_runtime_attempt(
    service: &TestService,
    (ticket, worker, sender): (Ticket, Publisher, crate::PeerId),
    root: &ExecutionRoot,
    link_outputs: &crate::wire::LinkOutputs,
    requests: &mut Vec<crate::wire::DependencyRequest>,
    seed: &crate::wire::RuntimeSeed,
) -> Result<ContentId> {
    use crate::{
        runtime_receipt::{ObservedPath, RuntimeObservation, RuntimeReceipt},
        wire::{
            DependencyDecision, DependencyDemand, DependencyRequest, DependencyResolution,
            DependencySupply,
        },
    };
    let path = ObservedPath::new(b"/cc".to_vec())?;
    let request = DependencyRequest::Runtime(Box::new(RuntimeReceipt {
        incremental_guard: None,
        private_mounts: BTreeMap::new(),
        observations: vec![RuntimeObservation::Executed {
            path: path.clone(),
            image: path.clone(),
            chain: vec![path],
            interpreter: None,
            opened: 0,
            kernel_entries: BTreeMap::new(),
        }],
    }));
    let evidence = ContentId::of(b"origin-verified runtime dependency evidence");
    let first_sequence = u32::try_from(requests.len())?;
    for (sequence, decision) in [
        (first_sequence, DependencyDecision::Retry),
        (
            first_sequence
                .checked_add(1)
                .context("request sequence overflow")?,
            DependencyDecision::Verified {
                evidence,
                incremental_guard: evidence,
                seed: Box::new(seed.clone()),
            },
        ),
    ] {
        let demand = DependencyDemand {
            sequence,
            request: request.clone(),
        };
        assert_eq!(
            service.dependency_request(ticket, worker, demand.clone())?,
            None
        );
        let supply = |decision| DependencySupply {
            sequence,
            resolution: DependencyResolution {
                root: root.clone(),
                outputs: link_outputs.clone(),
                decision,
            },
            manifests: BTreeMap::new(),
        };
        // A live linker added the archive during the first attempt. Its
        // result cannot be published yet. A retry at that already expanded
        // root is valid; a second no-progress retry is not.
        let invalid = if sequence == first_sequence {
            DependencyDecision::Verified {
                evidence,
                incremental_guard: evidence,
                seed: Box::new(seed.clone()),
            }
        } else {
            DependencyDecision::Retry
        };
        assert!(
            service
                .dependency_supply(ticket, sender, supply(invalid))
                .is_err()
        );
        assert!(
            service
                .begin(ticket, worker, manifest(b"unapproved"))
                .is_err()
        );
        let approved = supply(decision);
        service.dependency_supply(ticket, sender, approved.clone())?;
        assert_eq!(
            service.dependency_request(ticket, worker, demand)?,
            Some(approved.resolution)
        );
        assert!(!service.inputs_staged(ticket, worker)?);
        requests.push(request.clone());
    }
    Ok(evidence)
}

#[tokio::test]
async fn abandoned_reservations_release_only_unclaimed_resources() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let owner = test_peer(3);
    let stranger = test_peer(4);
    let unused = service.open_admission(owner)?;
    assert!(service.abandon_admission(unused, stranger).is_err());
    assert!(service.abandon_admission(unused, owner)?);
    assert!(!service.abandon_admission(unused, owner)?);
    let used = service.open_admission(owner)?;
    let reply = service
        .sessions
        .admit(
            used,
            owner,
            None,
            request()?,
            ActionMode::Reuse.into(),
            BTreeMap::new(),
        )
        .await?;
    assert_eq!(reply.reply(), &NativeAdmission::Compile { ticket: used });
    assert!(!service.abandon_admission(used, owner)?);
    service.cancel_admission(used, owner)?;

    let unused = service.open_retention(owner)?;
    assert!(service.abandon_retention(unused, stranger).is_err());
    assert!(service.abandon_retention(unused, owner)?);
    assert!(!service.abandon_retention(unused, owner)?);
    let used = service.open_retention(owner)?;
    service.renew_retention(used, owner)?;
    assert!(!service.abandon_retention(used, owner)?);
    service.renew_retention(used, owner)?;
    service.close_retention(used, owner)?;
    drop(service);
    Ok(())
}

#[test]
fn retention_capacity_and_origin_index_recover_after_abandoned_opens() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let owner = test_peer(3);
    let stranger = test_peer(4);
    let slots = (0..service.limits.max_sessions)
        .map(|_| service.open_retention(owner))
        .collect::<Result<Vec<_>>>()?;
    assert!(
        service
            .open_retention(owner)
            .unwrap_err()
            .is::<NativeServiceBusy>()
    );
    assert_eq!(service.retained.count()?, slots.len());
    for ticket in slots {
        assert!(service.abandon_retention(ticket, owner)?);
    }
    assert_eq!(service.retained.count()?, 0);
    // Closed capabilities must not accumulate stale entries in the origin
    // index, which is scanned for each authorized input-source lookup.
    assert_eq!(service.retained.indexed_count()?, 0);
    let ticket = service.open_retention(owner)?;
    assert_eq!(
        service
            .close_retention(ticket, stranger)
            .unwrap_err()
            .downcast_ref::<NativeLeaseRejected>(),
        Some(&NativeLeaseRejected::Unauthorized)
    );
    service.close_retention(ticket, owner)?;
    assert_eq!(
        service
            .close_retention(ticket, owner)
            .unwrap_err()
            .downcast_ref::<NativeLeaseRejected>(),
        Some(&NativeLeaseRejected::Expired)
    );
    assert_eq!(service.retained.indexed_count()?, 0);
    drop(service);
    Ok(())
}

fn negotiation_request() -> Result<(ActionRequest, BTreeMap<TreeId, TreeManifest>)> {
    let trees = [
        input_tree(&[("a", b"first")])?,
        input_tree(&[("b", b"second")])?,
        input_tree(&[("c", b"third")])?,
    ]
    .into_iter()
    .map(|tree| Ok((tree.id()?, tree)))
    .collect::<Result<BTreeMap<_, _>>>()?;
    let recipe = TreeRecipe::union(empty_root().root, trees.keys().copied());
    let root = recipe.compose(&trees.iter().map(|(&id, tree)| (id, tree)).collect())?;
    let mut request = request()?;
    request.root = ExecutionRoot {
        id: root.id()?,
        recipe,
    };
    request.input_trees = trees.keys().copied().collect();
    Ok((request, trees))
}

async fn admit_negotiation(
    service: &TestService,
    ticket: Ticket,
    owner: crate::PeerId,
    request: &ActionRequest,
    mode: ActionMode,
    declared: BTreeMap<TreeId, TreeManifest>,
) -> Result<AdmissionDecision> {
    service
        .sessions
        .admit(ticket, owner, None, request.clone(), mode.into(), declared)
        .await
}

async fn negotiation_watch(
    service: &TestService,
    ticket: Ticket,
    owner: crate::PeerId,
    request: &ActionRequest,
    mode: ActionMode,
) -> Result<crate::wire::AdmissionWatch> {
    let NativeAdmission::InFlight { generation, .. } =
        admit_negotiation(service, ticket, owner, request, mode, BTreeMap::new())
            .await?
            .into_reply()
    else {
        bail!("expected the existing manifest producer");
    };
    Ok(crate::wire::AdmissionWatch { ticket, generation })
}

fn result_acquisitions(service: &TestService) -> usize {
    service
        .transport
        .result_acquisitions
        .load(std::sync::atomic::Ordering::Relaxed)
}

fn negotiation_usage(service: &TestService) -> usize {
    service
        .negotiation_bytes
        .load(std::sync::atomic::Ordering::Acquire)
}

fn evict_idle_manifests(service: &TestService) -> Result<()> {
    // Drop the idle cache and weak registry, but not any live ticket.
    *service
        .manifests
        .lock()
        .map_err(|_| anyhow!("manifest catalog poisoned"))? = ManifestCatalog::default();
    Ok(())
}

async fn publish_negotiated_result(
    service: &TestService,
    ticket: Ticket,
    bytes: &[u8],
) -> Result<ResultManifest> {
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    NativeSessions::lock(&service.get(ticket)?)?.publisher = worker;
    let output = manifest(bytes);
    let blob = output.outputs["obj"].test_file_blob();
    service.publish_worker(ticket, &output, &[(blob, bytes)])?;
    service.begin(ticket, worker, output.clone())?;
    assert_eq!(service.sessions.commit_async(ticket, worker).await?, output);
    Ok(output)
}

#[tokio::test]
async fn exact_replay_lookup_never_negotiates_inputs_and_observes_publication() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let (request, trees) = negotiation_request()?;
    let owner = test_peer(3);
    let reader = test_peer(4);
    let lookup = async |ticket| {
        let mut policy: crate::wire::AdmissionPolicy = ActionMode::Reuse.into();
        policy.lookup_only = true;
        service
            .sessions
            .admit(
                ticket,
                reader,
                None,
                request.clone(),
                policy,
                BTreeMap::new(),
            )
            .await
    };
    let available = service.session_slots.available_permits();
    let first = service.open_admission(reader)?;
    let miss = lookup(first).await?;
    assert_eq!(miss.reply(), &NativeAdmission::LookupMiss);
    assert_eq!(miss.reason(), AdmissionReason::LookupMiss);
    assert_eq!(negotiation_usage(&service), 0);
    assert_eq!(service.session_slots.available_permits(), available);
    let repeated = lookup(first).await?;
    assert_eq!(repeated.reply(), &NativeAdmission::LookupMiss);
    assert_eq!(repeated.reason(), AdmissionReason::RepeatedLookupMiss);
    // A second reservation can miss before compilation, then retry after
    // publication without ever having observed the intervening flight.
    let late = service.open_admission(reader)?;
    assert_eq!(lookup(late).await?.reason(), AdmissionReason::LookupMiss);
    let producer = service.open_admission(owner)?;
    assert_eq!(
        admit_negotiation(
            &service,
            producer,
            owner,
            &request,
            ActionMode::Reuse,
            trees
        )
        .await?
        .reply(),
        &NativeAdmission::Compile { ticket: producer }
    );
    let waiting = first;
    let NativeAdmission::InFlight { generation, .. } = lookup(waiting).await?.into_reply() else {
        bail!("lookup must observe the actual existing producer");
    };
    let output = publish_negotiated_result(&service, producer, b"published object").await?;
    service
        .wait_admission(
            reader,
            crate::wire::AdmissionWatch {
                ticket: waiting,
                generation,
            },
        )
        .await?;
    let hit = lookup(waiting).await?;
    assert!(matches!(hit.reply(), NativeAdmission::Hit { manifest, .. } if manifest == &output));
    let published = lookup(late).await?;
    assert!(
        matches!(published.reply(), NativeAdmission::Hit { manifest, .. } if manifest == &output)
    );
    service.cancel_admission(late, reader)?;
    assert_eq!(negotiation_usage(&service), 0);
    service.cancel_admission(waiting, reader)?;
    service.cancel_admission(producer, owner)?;
    drop(service);
    Ok(())
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verify a single unavailable-owner flight across partial declarations, replay and both waiting clients"
)]
async fn cold_manifest_negotiation_preserves_unavailable_owner_and_producer() -> Result<()> {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let (request, trees) = negotiation_request()?;
    let owner = test_peer(3);
    let original = service.open_admission(owner)?;
    assert_eq!(
        admit_negotiation(
            &service,
            original,
            owner,
            &request,
            ActionMode::Reuse,
            trees.clone()
        )
        .await?
        .reply(),
        &NativeAdmission::Compile { ticket: original }
    );
    let old = publish_negotiated_result(&service, original, b"old object").await?;
    service.cancel_admission(original, owner)?;
    assert!(matches!(
        service.worker.evict(request.action_fingerprint()?.key()?)?,
        Eviction::Removed { .. }
    ));
    let blob = old.outputs["obj"].test_file_blob();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            service.worker.collect_garbage(32)?;
            if service.worker.open_available_physical(blob)?.is_none() {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    evict_idle_manifests(&service)?;
    let baseline = result_acquisitions(&service);
    let stats = service.admission_stats();
    let producer = service.open_admission(owner)?;
    let first = admit_negotiation(
        &service,
        producer,
        owner,
        &request,
        ActionMode::Reuse,
        BTreeMap::new(),
    )
    .await?;
    assert_eq!(
        first.reply(),
        &NativeAdmission::MissingInputs {
            trees: request.input_trees.clone()
        }
    );
    assert!(
        matches!(first.owner(), Some(AdmissionOwnerEvidence::Unavailable { previous, evidence }) if previous == old.id()? && evidence.missing_content == 1)
    );
    assert_eq!(result_acquisitions(&service) - baseline, 1);
    let peer = test_peer(4);
    let other = test_peer(5);
    let waiter = service.open_admission(peer)?;
    let waiter2 = service.open_admission(other)?;
    let (watch, watch2) = tokio::try_join!(
        negotiation_watch(&service, waiter, peer, &request, ActionMode::Reuse),
        negotiation_watch(&service, waiter2, other, &request, ActionMode::Reuse),
    )?;
    assert_eq!(watch.generation, watch2.generation);
    let mut waiting = Box::pin(service.wait_admission(peer, watch));
    let mut waiting2 = Box::pin(service.wait_admission(other, watch2));
    poll_fn(|cx| {
        assert!(waiting.as_mut().poll(cx).is_pending());
        assert!(waiting2.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let deadline = NativeSessions::lock(&service.get(producer)?)?.expires;
    let mut remaining = request.input_trees.clone();
    for (&id, tree) in &trees {
        // Delay metadata, and evict idle entries between rounds. Only the
        // new declaration is sent; already validated trees are never resent.
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(
            service.session_slots.available_permits(),
            service.limits.max_sessions
        );
        remaining.remove(&id);
        let declared = BTreeMap::from([(id, tree.clone())]);
        let decision = admit_negotiation(
            &service,
            producer,
            owner,
            &request,
            ActionMode::Reuse,
            declared.clone(),
        )
        .await?;
        assert!(
            decision
                .negotiation_elapsed()
                .is_some_and(|elapsed| elapsed >= Duration::from_millis(10))
        );
        assert_eq!(decision.owner(), first.owner());
        assert_eq!(result_acquisitions(&service) - baseline, 1);
        if remaining.is_empty() {
            assert_eq!(
                decision.reply(),
                &NativeAdmission::Compile { ticket: producer }
            );
            assert_eq!(
                decision.reason(),
                AdmissionReason::Compile(crate::CompileReason::OwnerUnavailable)
            );
            assert_eq!(negotiation_usage(&service), 0);
            // A terminal replay cannot start another generation.
            assert!(
                admit_negotiation(
                    &service,
                    producer,
                    owner,
                    &request,
                    ActionMode::Reuse,
                    declared
                )
                .await
                .is_err()
            );
        } else {
            assert_eq!(
                decision.reply(),
                &NativeAdmission::MissingInputs {
                    trees: remaining.clone()
                }
            );
            assert!(negotiation_usage(&service) > 0);
            evict_idle_manifests(&service)?;
            // Identical immutable declarations may be replayed, but the
            // server must neither re-probe nor extend the negotiation lease.
            let replay = admit_negotiation(
                &service,
                producer,
                owner,
                &request,
                ActionMode::Reuse,
                declared,
            )
            .await?;
            assert_eq!(replay.reply(), decision.reply());
            service.renew(producer, Publisher::Client)?;
            assert_eq!(
                NativeSessions::lock(&service.get(producer)?)?.expires,
                deadline
            );
        }
        poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            assert!(waiting2.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    assert_eq!(
        service.session_slots.available_permits(),
        service.limits.max_sessions - 1
    );
    let output = publish_negotiated_result(&service, producer, b"replacement object").await?;
    tokio::time::timeout(Duration::from_secs(2), async {
        tokio::try_join!(waiting, waiting2)
    })
    .await??;
    for (ticket, peer) in [(waiter, peer), (waiter2, other)] {
        assert!(matches!(
            admit_negotiation(&service, ticket, peer, &request, ActionMode::Reuse, BTreeMap::new()).await?.into_reply(),
            NativeAdmission::Hit { manifest, .. } if manifest == output
        ));
        service.cancel_admission(ticket, peer)?;
    }
    let delta = service
        .admission_stats()
        .since(stats)
        .context("admission counters regressed")?;
    assert_eq!(delta.misses, 1);
    assert_eq!(delta.in_flight, 2);
    assert_eq!(delta.hits, 2);
    service.cancel_admission(producer, owner)?;
    drop(service);
    Ok(())
}

#[tokio::test]
async fn manifest_negotiation_refresh_does_not_hide_reuse_hit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let (request, trees) = negotiation_request()?;
    let owner = test_peer(3);
    let old = service.open_admission(owner)?;
    assert!(matches!(
        admit_negotiation(&service, old, owner, &request, ActionMode::Reuse, trees)
            .await?
            .reply(),
        NativeAdmission::Compile { .. }
    ));
    let original = publish_negotiated_result(&service, old, b"existing").await?;
    service.cancel_admission(old, owner)?;
    evict_idle_manifests(&service)?;
    let refresh = service.open_admission(owner)?;
    let baseline = result_acquisitions(&service);
    assert!(matches!(
        admit_negotiation(
            &service,
            refresh,
            owner,
            &request,
            ActionMode::Refresh,
            BTreeMap::new()
        )
        .await?
        .reply(),
        NativeAdmission::MissingInputs { .. }
    ));
    assert_eq!(result_acquisitions(&service), baseline);
    let other = test_peer(4);
    let hit = service.open_admission(other)?;
    assert!(matches!(
        admit_negotiation(&service, hit, other, &request, ActionMode::Reuse, BTreeMap::new()).await?.into_reply(),
        NativeAdmission::Hit { manifest, .. } if manifest == original
    ));
    let waiter = service.open_admission(other)?;
    let watch = negotiation_watch(&service, waiter, other, &request, ActionMode::Refresh).await?;
    service.cancel_admission(refresh, owner)?;
    service.cancel_admission(refresh, owner)?;
    tokio::time::timeout(Duration::from_secs(2), service.wait_admission(other, watch)).await??;
    assert_eq!(negotiation_usage(&service), 0);
    assert_eq!(service.status(hit)?, NativeStatus::Ready(original));
    service.cancel_admission(waiter, other)?;
    service.cancel_admission(hit, other)?;
    drop(service);
    Ok(())
}

#[tokio::test]
async fn invalid_manifest_continuations_cancel_only_their_own_generation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let (mut request, trees) = negotiation_request()?;
    request.result_fingerprint = Some(request.fingerprint.clone());
    let owner = test_peer(3);
    let other = test_peer(4);
    let mut old_generation = None;
    for fault in 0..6 {
        evict_idle_manifests(&service)?;
        let producer = service.open_admission(owner)?;
        assert!(matches!(
            admit_negotiation(
                &service,
                producer,
                owner,
                &request,
                ActionMode::Reuse,
                BTreeMap::new()
            )
            .await?
            .reply(),
            NativeAdmission::MissingInputs { .. }
        ));
        let waiter = service.open_admission(other)?;
        let watch = negotiation_watch(&service, waiter, other, &request, ActionMode::Reuse).await?;
        assert_ne!(old_generation, Some(watch.generation));
        old_generation = Some(watch.generation);
        // Unauthorized traffic cannot release another origin's producer.
        let error = admit_negotiation(
            &service,
            producer,
            other,
            &request,
            ActionMode::Reuse,
            BTreeMap::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<NativeLeaseRejected>(),
            Some(&NativeLeaseRejected::Unauthorized)
        );
        let mut changed = request.clone();
        let mut mode = ActionMode::Reuse;
        let mut declared = BTreeMap::new();
        match fault {
            0 => {
                // Same action key, but changed exact execution declaration.
                changed
                    .fingerprint
                    .components
                    .insert("different".into(), ContentId::of(b"execution"));
                assert_eq!(
                    changed.action_fingerprint()?.key()?,
                    request.action_fingerprint()?.key()?
                );
            }
            1 => mode = ActionMode::Refresh,
            2 => {
                let id = *trees.keys().next().context("missing fixture tree")?;
                declared.insert(id, empty_root());
            }
            3 => {
                declared.insert(empty_root().id()?, empty_root());
            }
            4 => {
                NativeSessions::lock(&service.get(producer)?)?.expires = Instant::now();
                assert_eq!(service.reap()?, 1);
            }
            5 => {
                service.reject_input_negotiation(producer, owner)?;
            }
            _ => unreachable!(),
        }
        assert!(
            admit_negotiation(&service, producer, owner, &changed, mode, declared)
                .await
                .is_err()
        );
        tokio::time::timeout(Duration::from_secs(2), service.wait_admission(other, watch))
            .await??;
        assert_eq!(negotiation_usage(&service), 0);
        service.cancel_admission(producer, owner)?;
        service.cancel_admission(waiter, other)?;
    }
    drop(service);
    Ok(())
}

#[tokio::test]
async fn dropped_manifest_continuation_releases_flight_while_promotion_waits() -> Result<()> {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let (request, trees) = negotiation_request()?;
    let owner = test_peer(3);
    let producer = service.open_admission(owner)?;
    assert!(matches!(
        admit_negotiation(
            &service,
            producer,
            owner,
            &request,
            ActionMode::Reuse,
            BTreeMap::new()
        )
        .await?
        .reply(),
        NativeAdmission::MissingInputs { .. }
    ));
    let original_charge = negotiation_usage(&service);
    let other = test_peer(4);
    let waiter = service.open_admission(other)?;
    let watch = negotiation_watch(&service, waiter, other, &request, ActionMode::Reuse).await?;
    let capacity = Arc::clone(&service.session_slots)
        .acquire_many_owned(u32::try_from(service.limits.max_sessions)?)
        .await?;
    let mut continuing = Box::pin(admit_negotiation(
        &service,
        producer,
        owner,
        &request,
        ActionMode::Reuse,
        trees.clone(),
    ));
    poll_fn(|cx| {
        assert!(continuing.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while negotiation_usage(&service) <= original_charge {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    // The complete metadata is charged while no active slot is available.
    // Dropping the authenticated request is equivalent to losing its stream.
    drop(continuing);
    tokio::time::timeout(Duration::from_secs(2), service.wait_admission(other, watch)).await??;
    tokio::time::timeout(Duration::from_secs(2), async {
        while negotiation_usage(&service) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    drop(capacity);
    assert!(
        admit_negotiation(
            &service,
            producer,
            owner,
            &request,
            ActionMode::Reuse,
            trees.clone()
        )
        .await
        .is_err()
    );
    assert_eq!(
        admit_negotiation(&service, waiter, other, &request, ActionMode::Reuse, trees)
            .await?
            .reply(),
        &NativeAdmission::Compile { ticket: waiter }
    );
    service.cancel_admission(waiter, other)?;
    service.cancel_admission(producer, owner)?;
    drop(service);
    Ok(())
}

#[tokio::test]
async fn manifest_negotiation_budget_is_shared_and_reclaimed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut service = service(dir.path())?;
    let (request, trees) = negotiation_request()?;
    let owner = test_peer(3);
    let partial = trees.into_iter().take(1).collect::<BTreeMap<_, _>>();
    let first = service.open_admission(owner)?;
    assert!(matches!(
        admit_negotiation(
            &service,
            first,
            owner,
            &request,
            ActionMode::Reuse,
            partial.clone()
        )
        .await?
        .reply(),
        NativeAdmission::MissingInputs { .. }
    ));
    let charge = negotiation_usage(&service);
    Arc::get_mut(&mut service.sessions)
        .context("fixture holds an unexpected session reference")?
        .limits
        .max_manifest_cache_bytes = charge;
    let mut distinct = request.clone();
    *distinct
        .fingerprint
        .components
        .values_mut()
        .next()
        .context("missing fingerprint component")? = ContentId::of(b"distinct");
    let second = service.open_admission(owner)?;
    let result = admit_negotiation(
        &service,
        second,
        owner,
        &distinct,
        ActionMode::Reuse,
        partial.clone(),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(negotiation_usage(&service), charge);
    service.cancel_admission(second, owner)?;
    service.cancel_admission(first, owner)?;
    assert_eq!(negotiation_usage(&service), 0);
    // The failed producer did not retain a flight or consume the shared budget.
    let third = service.open_admission(owner)?;
    assert!(matches!(
        admit_negotiation(
            &service,
            third,
            owner,
            &distinct,
            ActionMode::Reuse,
            partial
        )
        .await?
        .reply(),
        NativeAdmission::MissingInputs { .. }
    ));
    service.cancel_admission(third, owner)?;
    assert_eq!(negotiation_usage(&service), 0);
    drop(service);
    Ok(())
}

#[test]
fn tree_delivery_children_follow_parent_lifecycle() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let request = request()?;
    let id = *request.input_trees.iter().next().context("missing input")?;
    let sender = test_peer(3);
    let count =
        || -> Result<usize> { Ok(service.telemetry()?.tickets.context("busy telemetry")?.tree) };
    for terminal in 0..5 {
        let NativeAdmission::Compile { ticket } = service.admit(
            None,
            request.clone(),
            Publisher::Client,
            ActionMode::Reuse,
            BTreeMap::new(),
        )?
        else {
            bail!("expected native compilation")
        };
        let worker = delegate_input(&service, ticket, &request, sender, 42 + terminal)?;
        let target = TreeDeliveryTarget::Required(id);
        let orphan = service.reserve_tree_delivery(ticket, worker, target)?;
        assert_eq!(count()?, 1);
        // A reliable reservation reply never reached its caller.
        service.abandon_tree_delivery(orphan, worker)?;
        assert_eq!(count()?, 0);
        let child = service.reserve_tree_delivery(ticket, worker, target)?;
        let read = service.sessions.open_tree(child, worker)?;
        // A lost metadata response must not create another child.
        assert_eq!(service.sessions.open_tree(child, worker)?, read);
        let wrong = Publisher::Worker {
            peer: test_peer(1),
            job: 900,
        };
        assert!(service.sessions.open_tree(child, wrong).is_err());
        assert!(service.close_tree_delivery(child, wrong).is_err());
        assert!(run(service.sessions.open_incremental(child, worker)).is_err());
        assert_eq!(count()?, 1);
        match terminal {
            0 => service.close(ticket, Publisher::Client)?,
            1 => service.fail(ticket, worker)?,
            2 => {
                NativeSessions::lock(&service.sessions.get(ticket)?)?.expires = Instant::now();
                service.reap()?;
            }
            3 => {
                let Publisher::Worker { peer, job } = worker else {
                    unreachable!()
                };
                service.revoke_worker_job(peer, crate::wire::ReceiptClaim { job, ticket })?;
            }
            _ => {
                service.inputs_staged(ticket, worker)?;
                assert!(
                    service
                        .reserve_tree_delivery(ticket, worker, target)
                        .is_err()
                );
                service.fail(ticket, worker)?;
            }
        }
        assert_eq!(count()?, 0);
        assert!(service.sessions.open_tree(child, worker).is_err());
        service.close_tree_delivery(child, worker)?;
        assert!(
            service
                .reserve_tree_delivery(ticket, worker, target)
                .is_err()
        );
        if matches!(terminal, 1 | 4) {
            service.close(ticket, Publisher::Client)?;
        }
    }
    drop(service);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn parent_cancel_releases_seed_owner_during_lost_acquire_reply() -> Result<()> {
    use crate::wire::{OwnerLeaseReply, OwnerLeaseRequest};
    let directory = tempfile::tempdir()?;
    let service = service(directory.path())?;
    let identity = crate::IncrementalIdentity {
        family: ContentId::of(b"cancelled crate"),
        disambiguator: ContentId::of(b"compatible rustc"),
    };
    let root = directory.path().join("snapshot");
    std::fs::create_dir(&root)?;
    std::fs::write(root.join("query-cache"), b"verified seed")?;
    let tree = service.worker.capture_tree(&root)?;
    service
        .worker
        .remember_incremental(identity, service.worker.begin_incremental()?, tree)?;
    let worker = Publisher::Worker {
        peer: test_peer(2),
        job: 42,
    };
    let mut request = request()?;
    request.incremental = Some(identity);
    let NativeAdmission::Compile { ticket } =
        service.admit(None, request, worker, ActionMode::Reuse, BTreeMap::new())?
    else {
        bail!("expected compilation")
    };
    service.inputs_staged(ticket, worker)?;
    let child = service.reserve_tree_delivery(ticket, worker, TreeDeliveryTarget::Incremental)?;
    let pause = Arc::new(OwnerAcquirePause::default());
    *service.transport.paused_owner.lock().unwrap() = Some(pause.clone());
    let sessions = service.sessions.clone();
    let opening = tokio::spawn(async move { sessions.open_incremental(child, worker).await });
    tokio::time::timeout(Duration::from_secs(5), pause.acquired.notified()).await?;
    let group = pause.group.lock().unwrap().context("missing owner group")?;
    assert!(matches!(
        service
            .transport
            .leases
            .handle(OwnerLeaseRequest::Renew { group })?,
        OwnerLeaseReply::Renewed(_)
    ));
    service.fail(ticket, worker)?;
    assert!(
        tokio::time::timeout(Duration::from_secs(5), opening)
            .await??
            .is_err()
    );
    tokio::time::timeout(Duration::from_secs(5), pause.released.notified()).await?;
    assert_eq!(
        service
            .transport
            .leases
            .handle(OwnerLeaseRequest::Renew { group })?,
        OwnerLeaseReply::Expired
    );
    assert_eq!(
        service.telemetry()?.tickets.context("busy telemetry")?.tree,
        0
    );
    assert!(
        service
            .sessions
            .open_incremental(child, worker)
            .await
            .is_err()
    );
    Ok(())
}

#[test]
fn tree_reservation_racing_parent_close_cannot_outlive_parent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let request = request()?;
    let id = *request.input_trees.iter().next().context("missing input")?;
    for job in 0..16 {
        let NativeAdmission::Compile { ticket } = service.admit(
            None,
            request.clone(),
            Publisher::Client,
            ActionMode::Reuse,
            BTreeMap::new(),
        )?
        else {
            bail!("expected native compilation")
        };
        let worker = delegate_input(&service, ticket, &request, test_peer(3), job)?;
        let barrier = std::sync::Barrier::new(2);
        let reservation = std::thread::scope(|scope| -> Result<_> {
            let opened = scope.spawn(|| {
                barrier.wait();
                service.reserve_tree_delivery(ticket, worker, TreeDeliveryTarget::Required(id))
            });
            barrier.wait();
            service.close(ticket, Publisher::Client)?;
            opened
                .join()
                .map_err(|_| anyhow!("reservation thread panicked"))
        })?;
        if let Ok(child) = reservation {
            assert!(service.sessions.open_tree(child, worker).is_err());
            service.close_tree_delivery(child, worker)?;
        }
        let status = service.telemetry()?;
        assert_eq!(
            (status.action_in_use, status.required_delivery_in_use),
            (0, 0)
        );
        assert_eq!(status.tickets.context("busy telemetry")?.tree, 0);
    }
    drop(service);
    Ok(())
}
