use super::*;
use crate::{
    ActionFingerprint, Artifact, ContentId, Eviction, ExecutionRoot, TreeMetadata, TreeRecipe,
    TreeTimestamp,
};
use std::{
    collections::BTreeMap,
    io::{Read, Seek, SeekFrom},
};

#[test]
fn oversized_manifest_is_shared_while_live_without_idle_cache_ownership() -> Result<()> {
    let manifest = empty_root();
    let id = manifest.id()?;
    let input = Arc::new(InputManifest {
        blobs: Arc::new(manifest.blobs()?),
        manifest,
    });
    let mut catalog = ManifestCatalog::default();
    catalog.remember(id, Arc::clone(&input), 2, 1);
    assert!(catalog.entries.is_empty());
    assert!(Arc::ptr_eq(
        &catalog.get(id).context("live manifest not shared")?,
        &input,
    ));
    drop(input);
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
    Ok(())
}

// Production sessions use a real metadata catalog and a separate worker
// CAS. The in-process transport exercises the same exact owner protocol as
// the authenticated HTTP transport; no scheduler-side result upload shim.
struct TestWorker {
    peer: crate::PeerId,
    leases: crate::OwnerLeases,
    ingress: Arc<crate::TreeIngress>,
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
            ensure!(worker == self.peer, "unknown test worker");
            self.leases.handle(request)
        })
    }
}

impl crate::TreeIngressTransport for TestWorker {
    fn workers(&self) -> Result<BTreeMap<crate::PeerId, sccache_peer_identity::RouteSet>> {
        Ok(BTreeMap::from([(
            self.peer,
            sccache_peer_identity::RouteSet::new("127.0.0.1:12345".parse()?, []),
        )]))
    }
    fn ingress(
        &self,
        worker: crate::PeerId,
        request: crate::wire::TreeIngressRequest,
    ) -> crate::TreeIngressFuture<'_> {
        Box::pin(async move {
            ensure!(worker == self.peer, "unknown test worker");
            self.ingress.handle(request).await
        })
    }
}

struct TestService {
    sessions: Arc<NativeSessions>,
    worker: NativeStore,
    ingress: Arc<crate::TreeIngress>,
    _directory: tempfile::TempDir,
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
    fn admit(
        &self,
        trace: Option<crate::wire::TraceContext>,
        request: ActionRequest,
        publisher: Publisher,
        mode: ActionMode,
        declared: BTreeMap<TreeId, TreeManifest>,
    ) -> Result<NativeAdmission> {
        run(self
            .sessions
            .admit(trace, request, publisher, mode, declared))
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
            action.request.action_fingerprint()?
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

fn service(dir: &std::path::Path) -> Result<TestService> {
    service_with_store(NativeStore::open(dir)?)
}

fn service_with_store(store: NativeStore) -> Result<TestService> {
    store.publish_tree(&empty_root(), vec![])?;
    let directory = tempfile::tempdir()?;
    let worker = NativeStore::open(&directory.path().join("worker"))?;
    let ingress = ingress_service(worker.clone())?;
    let transport = Arc::new(TestWorker {
        peer: test_peer(1),
        leases: crate::OwnerLeases::new(worker.clone(), Duration::from_secs(60), 1024 * 1024)?,
        ingress: Arc::clone(&ingress),
    });
    let results = OwnerResults::new(
        crate::ResultCatalog::open(&directory.path().join("catalog"), 11, 1024 * 1024)?,
        transport.clone(),
        Duration::ZERO,
        2,
    )?;
    let sessions = Arc::new(NativeSessions::new(
        store,
        results,
        transport,
        SessionLimits {
            idle_timeout: Duration::from_secs(10),
            max_sessions: 8,
            max_result_bytes: 1024,
            max_result_blobs: 8,
            max_tree_bytes: 1024 * 1024,
            max_tree_blobs: 100,
            max_concurrent_uploads: 2,
            max_total_uploads: 4,
            max_manifest_cache_bytes: 1024 * 1024,
            peer_discovery_timeout: Duration::ZERO,
        },
    )?);
    Ok(TestService {
        sessions,
        worker,
        ingress,
        _directory: directory,
    })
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
        if state.kind == Kind::Action {
            let manifest = match &state.phase {
                Phase::Ready(Ready::Result(lease)) => lease.manifest(),
                _ => state
                    .negotiated_result()
                    .context("missing result preview")?,
            };
            Some(BlobRef {
                id,
                size: *manifest.blobs()?.get(&id).context("undeclared blob")?,
            })
        } else {
            None
        }
    };
    if let Some(blob) = result_blob {
        assert_eq!(
            service.authorize_blob_sources(ticket, publisher, &[blob])?,
            (Some(test_peer(1)), vec![false])
        );
        let (file, encoding) = service
            .worker
            .open_available_physical(blob)?
            .context("missing worker blob")?;
        crate::BlobReader::open(file, encoding)
    } else {
        let download = service.download(ticket, publisher, id)?;
        crate::BlobReader::open(download.file, download.encoding)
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
    assert_eq!(service.store().stats()?.blobs, 0);
    // A worker declaration alone is never sufficient to publish a receipt.
    assert!(service.commit(ticket, worker).is_err());
    assert_eq!(service.status(ticket)?, NativeStatus::Failed);
    assert_eq!(service.results().stats()?.entries, 0);
    assert!(matches!(
        service.admit(None, request()?, worker, ActionMode::Reuse, BTreeMap::new())?,
        NativeAdmission::Compile { .. }
    ));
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
        Ok::<_, anyhow::Error>(sum + probe.stage(part)?.allocated_bytes()?)
    })?;
    drop(probe);
    probe_dir.close()?;
    Ok(bytes)
}

#[test]
fn competing_trees_reserve_complete_missing_closures_and_retry() -> Result<()> {
    let dir = tempfile::tempdir()?;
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
    assert_eq!(store.space_status()?.forecast_bytes, Some(24));
    let blob = |bytes: &[u8]| BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    };
    drop(service.prepare_upload(a, client, blob(b"object"), BlobEncoding::Raw)?);
    assert_eq!(store.space_status()?.forecast_bytes, Some(24));
    upload_encoded(&service, a, client, blob(b"object"), b"object")?;
    upload_encoded(&service, b, client, blob(b"second"), b"second")?;
    let partial = store.space_status()?;
    assert_eq!(partial.forecast_bytes, Some(12));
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
    let dir = tempfile::tempdir()?;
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
    let status = store.space_status()?;
    assert_eq!(status.forecast_bytes, Some(0));
    assert_eq!(status.reserved_bytes, Some(0));
    assert_eq!(status.staged_bytes, Some(0));
    Ok(())
}

#[test]
fn transfer_larger_than_resident_budget_is_not_retryable() -> Result<()> {
    let dir = tempfile::tempdir()?;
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
    assert_eq!(store.space_status()?.forecast_bytes, Some(6));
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
    assert_eq!(
        service.admit(
            None,
            second.clone(),
            Publisher::Client,
            ActionMode::Reuse,
            BTreeMap::new()
        )?,
        NativeAdmission::InFlight { producer: None }
    );
    let output = manifest(b"object");
    let blob = output.outputs["obj"].test_file_blob();
    service.begin(ticket, worker, output.clone())?;
    service.publish_worker(ticket, &output, &[(blob, b"object")])?;
    assert_eq!(service.commit(ticket, worker)?, output);
    let NativeAdmission::Hit {
        ticket: hit,
        manifest,
    } = service.admit(
        None,
        second,
        Publisher::Client,
        ActionMode::Reuse,
        BTreeMap::new(),
    )?
    else {
        bail!("expected semantic hit")
    };
    assert_eq!(manifest, output);
    service.close(hit, Publisher::Client)?;
    service.close(ticket, Publisher::Client)?;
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
    assert_eq!(
        service.admit(
            None,
            request()?,
            Publisher::Client,
            ActionMode::Reuse,
            std::collections::BTreeMap::new()
        )?,
        NativeAdmission::InFlight { producer: None }
    );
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
    assert_eq!(service.store().stats()?.blobs, 0);
    assert_eq!(service.results().stats()?.entries, 1);
    assert!(
        service
            .download(ticket, Publisher::Client, blob.id)
            .is_err()
    );
    let NativeAdmission::Hit {
        ticket: second,
        manifest,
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
            BTreeMap<ContentId, u64>,
            Vec<Arc<BTreeMap<ContentId, u64>>>,
        ) -> Result<ScheduleReply>,
    ) -> Result<ScheduleReply> {
        match self.prepare_schedule(ticket, request, requester, selection)? {
            SchedulePreparation::Replay(reply) => Ok(reply),
            SchedulePreparation::Dispatch(mut reservation) => {
                let (blobs, trees) = reservation.placement_inputs();
                let reply = allocate(blobs, trees)?;
                reservation.finish(reply)
            }
        }
    }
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
        (Some(worker), vec![false])
    );
    assert!(
        service
            .download(ticket, Publisher::Client, missing[0].id)
            .is_err()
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
    let delivered = ClientDeliveryObservation {
        selected_bytes: 6,
        direct_bytes: 6,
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
        expected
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
        service.authorize_blob_sources(ticket, Publisher::Client, &missing)?,
        (Some(worker), vec![false])
    );
    let mut bytes = Vec::new();
    decoded_download(&service, ticket, Publisher::Client, missing[0].id)?
        .read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"object");
    service.fail(ticket, publisher)?;
    assert_eq!(
        service.schedule(ticket, &failed, test_peer(9), selection(), |_, _| bail!(
            "duplicate assignment after failure"
        ))?,
        expected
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
    Ok(())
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
        let service = &service;
        let closer = scope.spawn(move || -> Result<()> {
            started.recv_timeout(Duration::from_secs(5))?;
            service.close(ticket, Publisher::Client)?;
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
        closer.join().map_err(|_| anyhow!("closer panicked"))??;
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
    Ok(())
}

fn verify_package_plan_authorization(
    service: &NativeSessions,
    ticket: Ticket,
    worker: Publisher,
    blob: BlobRef,
) -> Result<()> {
    assert!(
        service
            .plan_packages(
                ticket,
                Publisher::Client,
                &[blob],
                u64::MAX,
                crate::PackageTransferCost::default()
            )
            .is_err()
    );
    assert!(
        service
            .plan_packages(
                ticket,
                worker,
                &[BlobRef {
                    id: ContentId::of(b"unrelated"),
                    size: 9
                }],
                u64::MAX,
                crate::PackageTransferCost::default()
            )
            .is_err()
    );
    assert!(
        service
            .plan_packages(
                ticket,
                worker,
                &[blob, blob],
                u64::MAX,
                crate::PackageTransferCost::default()
            )
            .is_err()
    );
    assert_eq!(
        service.plan_packages(
            ticket,
            worker,
            &[blob],
            u64::MAX,
            crate::PackageTransferCost::default()
        )?,
        []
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
    let offer = run(service.offer_remote_tree(sender, manifest.clone()))?;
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
    assert_eq!(service.store().stats()?.blobs, 0);
    assert!(service.worker.lookup_tree(id)?.is_some());
    assert_eq!(id, manifest.id()?);
    let again = run(service.offer_remote_tree(sender, manifest))?;
    assert_eq!(again.missing, []);
    assert_eq!(run(service.commit_remote_tree(again.ticket, sender))?, id);
    assert!(run(service.renew_remote_tree(again.ticket, sender))?.valid_for > Duration::ZERO);

    let mut request = request()?;
    request.root = ExecutionRoot {
        id,
        recipe: TreeRecipe::union(metadata, [id]),
    };
    request.input_trees = BTreeSet::from([id]);
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 42,
    };
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        request.clone(),
        worker,
        ActionMode::Reuse,
        std::collections::BTreeMap::new(),
    )?
    else {
        bail!("expected native action");
    };
    run(service.close_remote_tree(offer.ticket, sender))?;
    run(service.close_remote_tree(again.ticket, sender))?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match service.worker.evict_tree(id)? {
            Eviction::Removed {
                unreferenced_logical_bytes: 9,
            } => break,
            Eviction::Pinned if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10))
            }
            other => anyhow::bail!("unexpected worker eviction result: {other:?}"),
        }
    }
    // The scheduler never owned these bytes. Worker eviction leaves only
    // the already admitted immutable metadata.
    service.worker.collect_garbage(16)?;
    assert!(service.worker.open_available_physical(blob)?.is_none());
    assert!(service.store().open_available_physical(blob)?.is_none());
    assert!(service.open_tree(id, worker, Ticket([0; 32])).is_err());
    let unrelated = service.store().publish_tree(
        &TreeManifest {
            root: metadata,
            entries: BTreeMap::new(),
        },
        vec![],
    )?;
    assert!(service.open_tree(unrelated, worker, ticket).is_err());
    assert!(service.open_tree(id, Publisher::Client, ticket).is_err());
    let read = service.open_tree(id, worker, ticket)?;
    verify_package_plan_authorization(&service, read.ticket, worker, blob)?;
    assert_eq!(
        service.authorize_blob_sources(read.ticket, worker, &[blob])?,
        (None, vec![false])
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
    // Merely discovering a direct source must not trigger origin backfill.
    assert_eq!(service.poll_input(ticket)?, InputPoll::Waiting);
    assert!(
        service
            .download(read.ticket, Publisher::Client, blob.id)
            .is_err()
    );
    assert!(
        service
            .download(read.ticket, worker, blob.id)
            .unwrap_err()
            .is::<NativeContentPending>()
    );
    assert_eq!(
        service.poll_input(ticket)?,
        InputPoll::Demand(InputDemand { tree: id, blob })
    );
    service.backfill_input(ticket, blob, &b"tree data"[..])?;
    assert_eq!(
        service.authorize_blob_sources(read.ticket, worker, &[blob])?,
        (None, vec![true])
    );
    let mut contents = Vec::new();
    decoded_download(&service, read.ticket, worker, blob.id)?.read_to_end(&mut contents)?;
    assert_eq!(contents, b"tree data");
    service.close(read.ticket, worker)?;
    service.fail(ticket, worker)?;
    let retention = NativeStore::blob_retention_manifest(blob)?.id()?;
    assert_eq!(
        service.store().evict_tree(retention)?,
        Eviction::Removed {
            unreferenced_logical_bytes: 9,
        }
    );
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
    let NativeAdmission::Hit { ticket, manifest } = service.admit(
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
    let first = service.store().package_slot(identity(1), 2)?;
    assert!(service.store().package_slot(identity(1), 2).is_err());
    let second = service.store().package_slot(identity(2), 2)?;
    assert!(service.store().package_slot(identity(3), 2).is_err());
    drop(first);
    let third = service.store().package_slot(identity(3), 2)?;
    assert!(service.store().package_slot(identity(1), 2).is_err());
    drop((second, third));
    assert!(service.store().package_slot(identity(1), 2).is_ok());
    Ok(())
}

#[cfg(feature = "async-io")]
#[tokio::test]
async fn package_upload_reservations_release_on_drop_and_invalid_input() -> Result<()> {
    use crate::PackageCompression;
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir()?;
    let service = service(dir.path())?;
    let limits = PackageImportLimits {
        retain_original: false,
        max_concurrent_imports: 8,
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
        match service.prepare_package(identity, length, limits)? {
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
    assert_eq!(std::fs::read_dir(dir.path().join("staging"))?.count(), 0);
    assert_eq!(service.active_uploads.load(Ordering::Acquire), 0);
    assert!(service.lookup_package(identity, limits)?.is_none());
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
    assert_eq!(
        service.admit(
            None,
            request()?,
            client,
            ActionMode::Refresh,
            std::collections::BTreeMap::new()
        )?,
        NativeAdmission::InFlight { producer: None }
    );
    let NativeAdmission::Hit {
        ticket: reader,
        manifest: current,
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
    let counts = service.admission_stats();
    assert_eq!(counts.hits, 2);
    assert_eq!(counts.misses, 1);
    assert_eq!(counts.refreshes, 2);
    assert_eq!(counts.in_flight, 1);
    assert_eq!(counts.errors, 0);
    assert_eq!(service.results().stats()?.entries, 1);
    assert_eq!(service.store().stats()?.blobs, 0);
    assert_eq!(service.worker.collect_garbage(8)?.blobs, 0);
    let mut bytes = Vec::new();
    decoded_download(&service, reader, client, old_blob.id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"old");
    service.close(first, client)?;
    service.close(reader, client)?;
    service.close(next, client)?;
    service.close(latest, client)?;
    Ok(())
}

#[test]
fn lazy_manifest_admission_and_cross_action_backfill_are_single_flight() -> Result<()> {
    use crate::{TreeEntry, TreePath};
    let directory = tempfile::tempdir()?;
    let service = service(directory.path())?;
    let root = empty_root().root;
    let bytes = b"shared content";
    let blob = BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    };
    let other = BlobRef {
        id: ContentId::of(b"unused"),
        size: 6,
    };
    let tree = TreeManifest {
        root,
        entries: BTreeMap::from([
            (
                TreePath::new(b"used".to_vec())?,
                TreeEntry::File {
                    blob,
                    metadata: root,
                },
            ),
            (
                TreePath::new(b"worker-already-has".to_vec())?,
                TreeEntry::File {
                    blob: other,
                    metadata: root,
                },
            ),
        ]),
    };
    let id = tree.id()?;
    let mut first = request()?;
    first.root = ExecutionRoot {
        id,
        recipe: TreeRecipe::union(root, [id]),
    };
    first.input_trees = BTreeSet::from([id]);
    let mut second = first.clone();
    second
        .fingerprint
        .components
        .insert("second".into(), ContentId::of(b"second"));
    let worker1 = Publisher::Worker {
        peer: test_peer(1),
        job: 1,
    };
    let worker2 = Publisher::Worker {
        peer: test_peer(2),
        job: 2,
    };
    assert_eq!(
        service.admit(
            None,
            first.clone(),
            worker1,
            ActionMode::Reuse,
            BTreeMap::new()
        )?,
        NativeAdmission::MissingInputs {
            trees: BTreeSet::from([id])
        }
    );
    let NativeAdmission::Compile { ticket: a } = service.admit(
        None,
        first,
        worker1,
        ActionMode::Reuse,
        BTreeMap::from([(id, tree)]),
    )?
    else {
        bail!("metadata-only admission failed");
    };
    let NativeAdmission::Compile { ticket: b } =
        service.admit(None, second, worker2, ActionMode::Reuse, BTreeMap::new())?
    else {
        bail!("cached manifest admission failed");
    };
    assert_eq!(service.store().stats()?.blobs, 0);
    let ta = service.open_tree(id, worker1, a)?.ticket;
    let tb = service.open_tree(id, worker2, b)?.ticket;
    assert!(service.request_inputs(ta, worker2, vec![blob]).is_err());
    assert!(
        service
            .request_inputs(
                ta,
                worker1,
                vec![BlobRef {
                    id: blob.id,
                    size: blob.size + 1
                }]
            )
            .is_err()
    );
    service.request_inputs(ta, worker1, vec![blob])?;
    // The response can be lost after the scheduler registered the demand.
    service.request_inputs(ta, worker1, vec![blob])?;
    service.request_inputs(tb, worker2, vec![blob])?;
    assert_eq!(
        service.poll_input(a)?,
        InputPoll::Demand(InputDemand { tree: id, blob })
    );
    assert_eq!(
        service.poll_input(a)?,
        InputPoll::Demand(InputDemand { tree: id, blob })
    );
    assert_eq!(service.poll_input(b)?, InputPoll::Waiting);
    // An origin that is only holding a replayable demand does not occupy
    // a transfer permit. Busy transfer admission preserves that demand.
    assert_eq!(service.active_uploads.load(Ordering::Acquire), 0);
    let slots = (0..service.limits.max_total_uploads)
        .map(|_| service.upload_slot(UploadSource::Direct))
        .collect::<Result<Vec<_>>>()?;
    assert!(
        service
            .prepare_backfill(a, blob)
            .err()
            .unwrap()
            .is::<NativeServiceBusy>()
    );
    assert_eq!(
        service.poll_input(a)?,
        InputPoll::Demand(InputDemand { tree: id, blob })
    );
    drop(slots);
    assert!(service.backfill_input(b, blob, &bytes[..]).is_err());
    assert!(service.backfill_input(a, other, &b"unused"[..]).is_err());
    assert!(
        service
            .download(ta, worker1, blob.id)
            .unwrap_err()
            .is::<NativeContentPending>()
    );
    // A rejected source stream releases its reservation so a different origin can supply it.
    assert!(
        service
            .backfill_input(a, blob, &b"short"[..])
            .unwrap_err()
            .is::<NativeServiceBusy>()
    );
    assert_eq!(
        service.poll_input(a)?,
        InputPoll::Demand(InputDemand { tree: id, blob })
    );
    assert!(
        service
            .backfill_input(a, blob, &b"wrong content!"[..])
            .unwrap_err()
            .is::<NativeInputRejected>()
    );
    assert_eq!(
        service.poll_input(b)?,
        InputPoll::Demand(InputDemand { tree: id, blob })
    );
    service.backfill_input(b, blob, &bytes[..])?;
    // Replay after fulfillment must retain the blob without reopening a flight.
    service.request_inputs(ta, worker1, vec![blob])?;
    assert_eq!(service.poll_input(a)?, InputPoll::Waiting);
    assert_eq!(service.poll_input(b)?, InputPoll::Waiting);
    for (ticket, worker) in [(ta, worker1), (tb, worker2)] {
        let mut actual = Vec::new();
        decoded_download(&service, ticket, worker, blob.id)?.read_to_end(&mut actual)?;
        assert_eq!(actual, bytes);
        service.close(ticket, worker)?;
    }
    assert_eq!(service.store().stats()?.blobs, 1);
    assert!(service.store().open_available_blob(other)?.is_none());
    assert_eq!(service.active_uploads.load(Ordering::Acquire), 0);
    service.fail(a, worker1)?;
    service.fail(b, worker2)?;
    Ok(())
}

#[test]
fn cancelled_or_staged_source_releases_claim_to_another_live_origin() -> Result<()> {
    for staged in [false, true] {
        exercise_source_release(staged)?;
    }
    Ok(())
}

fn exercise_source_release(staged: bool) -> Result<()> {
    use crate::{TreeEntry, TreePath};
    let directory = tempfile::tempdir()?;
    let service = service(directory.path())?;
    let bytes = b"content";
    let blob = BlobRef {
        id: ContentId::of(bytes),
        size: bytes.len() as u64,
    };
    let root = empty_root().root;
    let tree = TreeManifest {
        root,
        entries: BTreeMap::from([(
            TreePath::new(b"file".to_vec())?,
            TreeEntry::File {
                blob,
                metadata: root,
            },
        )]),
    };
    let id = tree.id()?;
    let mut spec = request()?;
    spec.root = ExecutionRoot {
        id,
        recipe: TreeRecipe::union(root, [id]),
    };
    spec.input_trees = BTreeSet::from([id]);
    let worker = Publisher::Worker {
        peer: test_peer(1),
        job: 1,
    };
    let NativeAdmission::Compile { ticket: a } = service.admit(
        None,
        spec.clone(),
        worker,
        ActionMode::Reuse,
        BTreeMap::from([(id, tree)]),
    )?
    else {
        bail!("first admission failed")
    };
    spec.fingerprint
        .components
        .insert("other".into(), ContentId::of(b"other"));
    let NativeAdmission::Compile { ticket: b } =
        service.admit(None, spec, worker, ActionMode::Reuse, BTreeMap::new())?
    else {
        bail!("second admission failed")
    };
    let ta = service.open_tree(id, worker, a)?.ticket;
    let tb = service.open_tree(id, worker, b)?.ticket;
    service.request_inputs(ta, worker, vec![blob])?;
    service.request_inputs(tb, worker, vec![blob])?;
    assert_eq!(
        service.poll_input(a)?,
        InputPoll::Demand(InputDemand { tree: id, blob })
    );
    assert_eq!(service.poll_input(b)?, InputPoll::Waiting);
    if staged {
        // A worker independently acquired the blob. Mark staging complete
        // even though the origin had already claimed an unnecessary upload.
        assert!(service.inputs_staged(a, Publisher::Client).is_err());
        service.inputs_staged(a, worker)?;
        service.inputs_staged(a, worker)?;
        assert_eq!(service.poll_input(a)?, InputPoll::Complete);
        assert!(service.open_tree(id, worker, a).is_err());
        assert_eq!(service.active_uploads.load(Ordering::Acquire), 0);
    } else {
        service.close(a, Publisher::Client)?;
    }
    // The shared flight survives A, but its dead claim must not retain
    // the global upload slot until B happens to poll it.
    service.reap()?;
    assert_eq!(service.active_uploads.load(Ordering::Acquire), 0);
    assert_eq!(
        service.poll_input(b)?,
        InputPoll::Demand(InputDemand { tree: id, blob })
    );
    service.backfill_input(b, blob, &bytes[..])?;
    assert_eq!(service.active_uploads.load(Ordering::Acquire), 0);
    let mut actual = Vec::new();
    decoded_download(&service, tb, worker, blob.id)?.read_to_end(&mut actual)?;
    assert_eq!(actual, bytes);
    Ok(())
}

#[tokio::test]
async fn peer_backfill_uses_same_flight_and_falls_back_to_origin() -> Result<()> {
    use crate::{TreeEntry, TreePath};
    let directory = tempfile::tempdir()?;
    let mut service = service(directory.path())?;
    Arc::get_mut(&mut service.sessions)
        .context("test sessions shared")?
        .limits
        .peer_discovery_timeout = Duration::from_secs(1);
    let service = Arc::new(service);
    let root = empty_root().root;
    let first = BlobRef {
        id: ContentId::of(b"peer bytes"),
        size: 10,
    };
    let second = BlobRef {
        id: ContentId::of(b"origin bytes"),
        size: 12,
    };
    let third = BlobRef {
        id: ContentId::of(b"late peer"),
        size: 9,
    };
    let tree = TreeManifest {
        root,
        entries: BTreeMap::from([
            (
                TreePath::new(b"first".to_vec())?,
                TreeEntry::File {
                    blob: first,
                    metadata: root,
                },
            ),
            (
                TreePath::new(b"second".to_vec())?,
                TreeEntry::File {
                    blob: second,
                    metadata: root,
                },
            ),
            (
                TreePath::new(b"third".to_vec())?,
                TreeEntry::File {
                    blob: third,
                    metadata: root,
                },
            ),
        ]),
    };
    let id = tree.id()?;
    let mut spec = request()?;
    spec.root = ExecutionRoot {
        id,
        recipe: TreeRecipe::union(root, [id]),
    };
    spec.input_trees = BTreeSet::from([id]);
    let peer = test_peer(1);
    let worker = Publisher::Worker { peer, job: 1 };
    let NativeAdmission::Compile { ticket } = service.admit(
        None,
        spec,
        worker,
        ActionMode::Reuse,
        BTreeMap::from([(id, tree)]),
    )?
    else {
        bail!("metadata-only admission failed");
    };
    let delivery = service.open_tree(id, worker, ticket)?.ticket;
    service.request_inputs(delivery, worker, vec![first])?;
    assert_eq!(service.poll_input(ticket)?, InputPoll::Waiting);
    let claim = service
        .claim_peer_input(Duration::ZERO)
        .await?
        .context("peer claim missing")?;
    assert_eq!(claim.blob(), first);
    assert_eq!(claim.requester(), peer);
    assert_eq!(service.poll_input(ticket)?, InputPoll::Waiting);
    assert!(service.claim_peer_input(Duration::ZERO).await?.is_none());
    let started = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let recovery = {
        let sessions = Arc::clone(&service);
        let started = Arc::clone(&started);
        let resume = Arc::clone(&resume);
        tokio::spawn(async move {
            sessions
                .recover_peer_input(
                    claim,
                    Instant::now() + Duration::from_secs(5),
                    move |blob, store, _| {
                        let started = Arc::clone(&started);
                        let resume = Arc::clone(&resume);
                        async move {
                            started.notify_one();
                            resume.notified().await;
                            Ok(Some(store.stage_expected(blob, &b"peer bytes"[..])?))
                        }
                    },
                )
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), started.notified()).await?;
    recovery.abort();
    assert!(recovery.await.unwrap_err().is_cancelled());
    assert_eq!(service.active_uploads.load(Ordering::Acquire), 1);
    assert_eq!(service.poll_input(ticket)?, InputPoll::Waiting);
    resume.notify_one();
    tokio::time::timeout(Duration::from_secs(5), async {
        while service.active_uploads.load(Ordering::Acquire) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let mut bytes = Vec::new();
    decoded_download(&service, delivery, worker, first.id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"peer bytes");
    assert_eq!(service.poll_input(ticket)?, InputPoll::Waiting);

    service.request_inputs(delivery, worker, vec![second])?;
    let claim = service
        .claim_peer_input(Duration::ZERO)
        .await?
        .context("peer claim missing")?;
    assert_eq!(claim.blob(), second);
    // A wrong peer payload must not become visible; the failed claim
    // releases the same single flight to the origin.
    assert!(
        service
            .recover_peer_input(
                claim,
                Instant::now() + Duration::from_secs(1),
                |_, store, _| async move { Ok(Some(store.stage(&b"wrong bytes!"[..])?)) }
            )
            .await
            .is_err()
    );
    assert!(service.store().open_available_blob(second)?.is_none());
    assert_eq!(
        service.poll_input(ticket)?,
        InputPoll::Demand(InputDemand {
            tree: id,
            blob: second
        })
    );
    service.backfill_input(ticket, second, &b"origin bytes"[..])?;
    bytes.clear();
    decoded_download(&service, delivery, worker, second.id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"origin bytes");

    service.request_inputs(delivery, worker, vec![third])?;
    drop(
        service
            .claim_peer_input(Duration::ZERO)
            .await?
            .context("initial peer claim missing")?,
    );
    assert_eq!(
        service.poll_input(ticket)?,
        InputPoll::Demand(InputDemand {
            tree: id,
            blob: third
        })
    );
    let decline = InputDemand {
        tree: id,
        blob: third,
    };
    service.input_unavailable(ticket, decline)?;
    service.input_unavailable(ticket, decline)?; // lost acknowledgement

    assert_eq!(service.poll_input(ticket)?, InputPoll::Waiting);
    let claim = service
        .claim_peer_input(Duration::ZERO)
        .await?
        .context("renewed peer claim missing")?;
    drop(claim);
    let flight = service
        .backfills
        .lock()
        .unwrap()
        .get(&third.id)
        .and_then(Weak::upgrade)
        .context("missing flight")?;
    flight.lock()?.peer_retry_at = Some(Instant::now());
    let claim = service
        .claim_peer_input(Duration::ZERO)
        .await?
        .context("periodic peer retry missing")?;
    service.recover_peer_input(
        claim,
        Instant::now() + Duration::from_secs(1),
        |blob, store, _| async move { Ok(Some(store.stage_expected(blob, &b"late peer"[..])?)) },
    ).await?;
    bytes.clear();
    decoded_download(&service, delivery, worker, third.id)?.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"late peer");
    assert_eq!(service.active_uploads.load(Ordering::Acquire), 0);
    service.close(delivery, worker)?;
    service.fail(ticket, worker)?;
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
    assert_eq!(service.store().stats()?.blobs, 0);
    service.close(ticket, Publisher::Client)?;
    Ok(())
}

#[test]
fn peer_recovery_cannot_consume_last_direct_upload_slot() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let mut service = service(directory.path())?;
    let mut peers = Vec::new();
    for _ in 0..3 {
        peers.push(service.upload_slot(UploadSource::Peer)?);
    }
    assert!(
        matches!(service.upload_slot(UploadSource::Peer), Err(error) if error.is::<NativeServiceBusy>())
    );
    let direct = service.upload_slot(UploadSource::Direct)?;
    assert!(service.upload_slot(UploadSource::Direct).is_err());
    drop(direct);
    assert!(service.upload_slot(UploadSource::Peer).is_err());
    drop(peers);
    Arc::get_mut(&mut service.sessions)
        .context("test sessions shared")?
        .limits
        .max_total_uploads = 1;
    let peer = service.upload_slot(UploadSource::Peer)?;
    assert!(service.upload_slot(UploadSource::Direct).is_err());
    drop(peer);
    assert_eq!(service.active_uploads.load(Ordering::Acquire), 0);
    Ok(())
}

fn test_peer(value: u8) -> crate::PeerId {
    crate::PeerId::from_digest([value; 32])
}

#[test]
fn session_telemetry_reports_contended_tickets_without_waiting() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let service = service(temp.path())?;
    let ticket = service.register(Kind::Action, Publisher::Client, Phase::Failed)?;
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
    assert_eq!(status.max_uploads, 4);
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
    let _map = service.sessions()?;
    assert!(service.telemetry()?.tickets.is_none());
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
    assert_eq!(service.store().stats()?.blobs, 0);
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
    assert!(
        service
            .prepare_upload(ticket, client, blob, BlobEncoding::Raw)
            .is_err()
    );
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
    assert_eq!(run(service.commit(ticket))?, tree.id()?);
    Ok(())
}
