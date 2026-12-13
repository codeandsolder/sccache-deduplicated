//! Standalone immutable metadata and worker-ingress benchmarks without network I/O.
#![cfg(all(target_os = "linux", feature = "store"))]

use anyhow::{Context, Result, bail, ensure};
use rustix::time::{ClockId, clock_gettime};
use sccache_build::{
    Artifact, BlobRef, ContentId, NativeSessions, OwnerDirectory, OwnerDiscovery, OwnerLeaseFuture,
    OwnerLeaseTransport, OwnerResults, PackageCatalogFuture, PeerId, ResultCatalog, ResultManifest,
    SessionLimits, TreeEntry, TreeId, TreeIngressFuture, TreeIngressTransport, TreeManifest,
    TreeMetadata, TreePath, VerifiedOwnerManifest,
    wire::{
        LeaseRenewal, OwnerLeaseReply, OwnerLeaseRequest, TreeIngressReply, TreeIngressRequest,
        TreeOffer,
    },
};
use sccache_peer_identity::RouteSet;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

struct Allocator;
static TRACK: AtomicBool = AtomicBool::new(false);
static CALLS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);

fn record(size: usize) {
    if TRACK.load(Ordering::Relaxed) {
        CALLS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(size, Ordering::Relaxed);
    }
}

// SAFETY: All allocation operations forward their original layout and pointer
// to the system allocator; instrumentation does not allocate or unwind.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: The caller guarantees the allocator contract.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: The caller guarantees the allocator contract.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record(size);
        // SAFETY: The caller guarantees the allocator contract.
        unsafe { System.realloc(ptr, layout, size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: The caller guarantees the allocator contract.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

fn cpu_time() -> Result<Duration> {
    let t = clock_gettime(ClockId::ProcessCPUTime);
    Ok(Duration::new(t.tv_sec.try_into()?, t.tv_nsec.try_into()?))
}

fn measure(
    label: &str,
    iterations: usize,
    metadata: u64,
    f: impl FnOnce() -> Result<()>,
) -> Result<()> {
    CALLS.store(0, Ordering::Relaxed);
    BYTES.store(0, Ordering::Relaxed);
    let cpu = cpu_time()?;
    let wall = Instant::now();
    TRACK.store(true, Ordering::Relaxed);
    let result = f();
    TRACK.store(false, Ordering::Relaxed);
    let cpu = cpu_time()?.saturating_sub(cpu);
    println!(
        "{label}: iterations={iterations} metadata_bytes={metadata} cpu={cpu:?} wall={:?} allocations={} requested_bytes={}",
        wall.elapsed(),
        CALLS.load(Ordering::Relaxed),
        BYTES.load(Ordering::Relaxed)
    );
    result
}

fn tree(namespace: u32, files: u32) -> Result<TreeManifest> {
    tree_with_blobs(files, |i| {
        let key = if i % 4 == 3 { i - 1 } else { i };
        let id = ContentId::of(&((u64::from(namespace) << 32) | u64::from(key)).to_le_bytes());
        Ok(BlobRef {
            id,
            size: 1024 + u64::from(key % 4096),
        })
    })
}

fn tree_with_blobs(files: u32, blob: impl Fn(u32) -> Result<BlobRef>) -> Result<TreeManifest> {
    let root = TreeMetadata::COMPILER_DIRECTORY;
    let mut entries =
        BTreeMap::from([(TreePath::new(b"lib".to_vec())?, TreeEntry::Directory(root))]);
    for i in 0..files {
        entries.insert(
            TreePath::new(format!("lib/object-{i:05}.rlib").into_bytes())?,
            TreeEntry::File {
                blob: blob(i)?,
                metadata: TreeMetadata::compiler_file(0o644),
            },
        );
    }
    Ok(TreeManifest { root, entries })
}

fn output_manifest(files: u32) -> Result<ResultManifest> {
    Ok(ResultManifest {
        exit_code: 0,
        outputs: (1..=4)
            .map(|i| Ok((format!("output-{i}"), Artifact::Tree(tree(i, files)?))))
            .collect::<Result<_>>()?,
        stdout: None,
        stderr: None,
    })
}

/// Eight simultaneous origins each validate four prefixes and a final
/// receipt. Isolate root preparation, response overlays, and retained runtime
/// layer selection from the cost of the mutable observation replay itself.
#[test]
#[ignore = "allocation and CPU benchmark"]
fn repeated_runtime_namespace_metadata() -> Result<()> {
    use sccache_build::{
        BuildPath, PreparedComposition, PreparedTree, ReferenceBlobProvider, TreeLayerKind,
        TreeRecipe, runtime_receipt::namespace::ManifestNamespace,
    };
    let provider = ReferenceBlobProvider::new(|_| bail!("metadata benchmark read content"));
    let toolchain = PreparedTree::from_references(tree(0, 20_000)?, &provider)?;
    let mut runtime = tree(1, 2_000)?;
    runtime.entries = runtime
        .entries
        .into_iter()
        .map(|(path, entry)| {
            let mut bytes = b"runtime/".to_vec();
            bytes.extend_from_slice(path.as_bytes());
            Ok((TreePath::new(bytes)?, entry))
        })
        .collect::<Result<_>>()?;
    runtime.entries.insert(
        TreePath::new(b"runtime".to_vec())?,
        TreeEntry::Directory(runtime.root),
    );
    let runtime = PreparedTree::from_references(runtime, &provider)?;
    let packages = vec![toolchain, runtime];
    let mut recipe = TreeRecipe::union(
        TreeMetadata::COMPILER_DIRECTORY,
        packages.iter().map(PreparedTree::id),
    );
    recipe.layers[1].kind = TreeLayerKind::RuntimeContent;
    let snapshot = PreparedComposition::new(recipe.clone(), &packages)?.finish_namespace()?;
    let id = snapshot.root().id;
    let response = TreeManifest {
        root: snapshot.manifest().root,
        entries: BTreeMap::from([(
            TreePath::new(b"response.rsp".to_vec())?,
            TreeEntry::File {
                blob: BlobRef {
                    id: ContentId::of(b"args"),
                    size: 4,
                },
                metadata: TreeMetadata::compiler_file(0o644),
            },
        )]),
    };
    let directory = BuildPath::new(b"/runtime/lib".to_vec())?;
    let metadata = sccache_binary_codec::encoding().encoded_size(snapshot.manifest())?;
    let concurrent = |work: &(dyn Fn() -> Result<()> + Sync)| -> Result<()> {
        std::thread::scope(|scope| {
            let tasks = (0..8).map(|_| scope.spawn(work)).collect::<Vec<_>>();
            for task in tasks {
                task.join()
                    .map_err(|_| anyhow::anyhow!("benchmark worker panicked"))??;
            }
            Ok(())
        })
    };
    measure(
        "runtime namespaces, repeated composition",
        40,
        metadata,
        || {
            concurrent(&|| {
                for _ in 0..5 {
                    let (mut root, members) = recipe.compose_prepared_membership(&packages)?;
                    ensure!(members.is_empty() && root.id()? == id);
                    root.entries.extend(response.entries.clone());
                    root.validate()?;
                    let namespace = ManifestNamespace::new(&root, BTreeMap::new())?;
                    ensure!(namespace.children(&directory)?.len() == 2_000);
                }
                let selected =
                    packages[1].select_paths(packages[1].manifest().entries.keys().cloned())?;
                let mut projected = recipe.clone();
                projected.layers[1].tree = selected.id();
                ensure!(PreparedComposition::new(projected, &packages)?.finish()?.id == id);
                Ok(())
            })
        },
    )?;
    measure("runtime namespaces, verified reuse", 40, metadata, || {
        concurrent(&|| {
            let cached = PreparedComposition::new(recipe.clone(), &packages)?.finish_namespace()?;
            ensure!(cached.root().id == id);
            for _ in 0..5 {
                let namespace = ManifestNamespace::new_prepared(
                    &cached,
                    BTreeMap::new(),
                    Some(response.clone()),
                )?;
                ensure!(namespace.children(&directory)?.len() == 2_000);
            }
            let selected = packages[1]
                .select_matching(|_, entry| !matches!(entry, TreeEntry::Directory(_)))?
                .context("missing retained runtime closure")?;
            ensure!(selected.id() == recipe.layers[1].tree);
            Ok(())
        })
    })?;
    Ok(())
}

#[test]
fn representative_metadata_round_trip() -> Result<()> {
    let codec = sccache_binary_codec::encoding();
    let toolchain = tree(0, 1000)?;
    let result = output_manifest(250)?;
    let tree_bytes = codec.encode(&toolchain)?;
    let result_bytes = codec.encode(&result)?;
    assert_eq!(codec.encoded_size(&toolchain)?, tree_bytes.len() as u64);
    assert_eq!(codec.encoded_size(&result)?, result_bytes.len() as u64);

    let received_tree: TreeManifest = codec.decode(&tree_bytes)?;
    assert_eq!(received_tree, toolchain);
    assert_eq!(received_tree.id()?, toolchain.id()?);
    let received_result: ResultManifest =
        codec.decode_from(result_bytes.as_slice(), result_bytes.len() as u64)?;
    assert_eq!(received_result, result);
    assert_eq!(received_result.id()?, result.id()?);
    assert_eq!(codec.encode(&received_result)?, result_bytes);
    assert_eq!(codec.encode(&received_tree)?, tree_bytes);
    assert!(
        codec
            .decode::<TreeManifest>(&tree_bytes[..tree_bytes.len() - 1])
            .is_err()
    );
    Ok(())
}

#[test]
#[ignore = "isolated representative codec benchmark"]
fn benchmark_typed_metadata_codec() -> Result<()> {
    const N: usize = 8;
    fn benchmark<T: serde::Serialize + serde::de::DeserializeOwned + PartialEq>(
        label: &str,
        value: &T,
    ) -> Result<()> {
        let codec = sccache_binary_codec::encoding();
        let data = codec.encode(value)?;
        let size = codec.encoded_size(value)?;
        ensure!(size == data.len() as u64);
        measure(&format!("{label} encode"), N, size, || {
            for _ in 0..N {
                std::hint::black_box(codec.encode(std::hint::black_box(value))?);
            }
            Ok(())
        })?;
        measure(&format!("{label} decode"), N, size, || {
            for _ in 0..N {
                let decoded: T = codec.decode(std::hint::black_box(&data))?;
                std::hint::black_box(decoded);
            }
            Ok(())
        })?;
        measure(&format!("{label} streaming decode"), N, size, || {
            for _ in 0..N {
                let decoded: T = codec.decode_from(std::io::Cursor::new(&data), size)?;
                std::hint::black_box(decoded);
            }
            Ok(())
        })?;
        ensure!(codec.decode::<T>(&data)? == *value);
        Ok(())
    }
    let codec = sccache_binary_codec::encoding();
    let tree = tree(0, 20_000)?;
    let result = output_manifest(5_000)?;
    benchmark("20k-entry toolchain", &tree)?;
    benchmark("four 5k-entry output trees", &result)?;
    ensure!(
        codec
            .decode::<ResultManifest>(&codec.encode(&result)?)?
            .id()?
            == result.id()?
    );
    Ok(())
}

struct Transport {
    peers: Vec<PeerId>,
    tree: TreeId,
    attempts: AtomicUsize,
}

impl OwnerLeaseTransport for Transport {
    fn live_workers(&self) -> Result<Vec<PeerId>> {
        Ok(self.peers.clone())
    }
    fn request(&self, worker: PeerId, request: OwnerLeaseRequest) -> OwnerLeaseFuture<'_> {
        Box::pin(async move {
            match request {
                OwnerLeaseRequest::Acquire { .. } => {
                    if worker == self.peers[0] {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    Ok(OwnerLeaseReply::Unavailable)
                }
                OwnerLeaseRequest::Release { .. } => Ok(OwnerLeaseReply::Released),
                _ => bail!("unexpected owner request"),
            }
        })
    }
}

impl TreeIngressTransport for Transport {
    fn workers(&self) -> Result<BTreeMap<PeerId, RouteSet>> {
        Ok(self
            .peers
            .iter()
            .copied()
            .map(|peer| {
                (
                    peer,
                    RouteSet::new(SocketAddr::from(([127, 0, 0, 1], 12345)), []),
                )
            })
            .collect())
    }
    fn ingress(&self, _worker: PeerId, request: TreeIngressRequest) -> TreeIngressFuture<'_> {
        Box::pin(async move {
            match request {
                TreeIngressRequest::Offer { ticket, .. } => {
                    let n = self.attempts.fetch_add(1, Ordering::Relaxed);
                    ensure!(
                        n % self.peers.len() == self.peers.len() - 1,
                        "simulated failed route"
                    );
                    Ok(TreeIngressReply::Offered {
                        offer: TreeOffer {
                            ticket,
                            id: self.tree,
                            missing: Vec::new(),
                        },
                        lease: LeaseRenewal {
                            valid_for: Duration::from_secs(60),
                        },
                    })
                }
                TreeIngressRequest::Commit { .. } => Ok(TreeIngressReply::Committed(self.tree)),
                TreeIngressRequest::Release { .. } => Ok(TreeIngressReply::Released),
                TreeIngressRequest::Renew { .. }
                | TreeIngressRequest::Refresh { .. }
                | TreeIngressRequest::IncrementalHead(_)
                | TreeIngressRequest::IncrementalStamp(_)
                | TreeIngressRequest::IncrementalAnnouncement
                | TreeIngressRequest::IncrementalAnnounced { .. }
                | TreeIngressRequest::IncrementalRetire { .. } => {
                    bail!("unexpected ingress request")
                }
            }
        })
    }
    fn package_catalog(
        &self,
        _worker: PeerId,
        _query: Arc<sccache_build::PackageCatalogQuery>,
    ) -> PackageCatalogFuture<'_> {
        Box::pin(async { bail!("unexpected package catalog request") })
    }
}

#[test]
#[ignore = "isolated synthetic performance benchmark"]
fn benchmark_manifest_metadata() -> Result<()> {
    const N: usize = 8;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let toolchain = tree(0, 20_000)?;
    let result = output_manifest(5_000)?;
    let transport = Arc::new(Transport {
        peers: (1..=8).map(|i| PeerId::from_digest([i; 32])).collect(),
        tree: toolchain.id()?,
        attempts: AtomicUsize::new(0),
    });
    let owners = OwnerDirectory::new(transport.clone(), Duration::ZERO, 4)?;
    let raw = vec![result.clone(); N];
    measure(
        "large-output verify + hedged misses",
        N,
        sccache_binary_codec::encoding().encoded_size(&result)?,
        || {
            runtime.block_on(async {
        for manifest in raw {
            let verified = VerifiedOwnerManifest::new(manifest)?;
            ensure!(matches!(owners.discover(Some(transport.peers[0]), &verified).await?, OwnerDiscovery::Unavailable(e) if e.missing_content == 8));
        }
        Ok(())
    })
        },
    )?;
    let dir = tempfile::tempdir()?;
    let results = OwnerResults::new(
        ResultCatalog::open(dir.path(), 1, 64 * 1024 * 1024)?,
        transport.clone(),
        Duration::ZERO,
        4,
    )?;
    let sessions = NativeSessions::new(
        results,
        transport.clone(),
        SessionLimits {
            idle_timeout: Duration::from_secs(60),
            max_sessions: 8,
            max_result_bytes: u64::MAX,
            max_result_blobs: 100_000,
            max_tree_bytes: u64::MAX,
            max_tree_blobs: 100_000,
            max_manifest_cache_bytes: 64 * 1024 * 1024,
            peer_discovery_timeout: Duration::ZERO,
        },
    )?;
    let raw = vec![toolchain.clone(); N];
    let sender = PeerId::from_digest([99; 32]);
    measure(
        "toolchain offer + eight-route retry + commit",
        N,
        sccache_binary_codec::encoding().encoded_size(&toolchain)?,
        || {
            runtime.block_on(async {
                for manifest in raw {
                    let offer = sessions
                        .offer_remote_tree(sessions.reserve_remote_tree(sender)?, sender, manifest)
                        .await?;
                    ensure!(
                        sessions.commit_remote_tree(offer.ticket, sender).await? == transport.tree
                    );
                    sessions.close_remote_tree(offer.ticket, sender).await?;
                }
                ensure!(transport.attempts.load(Ordering::Relaxed) == N * 8);
                Ok(())
            })
        },
    )
}

/// Count allocator traffic across the actual worker offer and publication,
/// including blocking runtime threads. Construct the incoming declarations
/// outside the measurement, as if they have already been decoded from wire.
#[test]
#[ignore = "worker ingress latency and allocation benchmark"]
fn benchmark_worker_tree_ingress() -> Result<()> {
    use sccache_build::{BlobEncoding, NativeStore, TreeIngress, TreeIngressLimits, wire::Ticket};

    const DISTINCT: u32 = 256;
    let payloads = (0..DISTINCT)
        .map(|i| {
            let bytes = i.to_le_bytes().repeat(1024);
            let blob = BlobRef {
                id: ContentId::of(&bytes),
                size: u64::try_from(bytes.len())?,
            };
            Ok((blob, bytes))
        })
        .collect::<Result<Vec<_>>>()?;
    let manifest = tree_with_blobs(20_000, |i| Ok(payloads[usize::try_from(i % DISTINCT)?].0))?;
    let metadata = sccache_binary_codec::encoding().encoded_size(&manifest)?;
    let id = manifest.id()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let dir = tempfile::tempdir()?;
    let store = NativeStore::open(dir.path())?;
    let service = Arc::new(TreeIngress::new(
        store.clone(),
        TreeIngressLimits {
            idle_timeout: Duration::from_secs(60),
            metadata_bytes: 128 * 1024 * 1024,
            concurrent_uploads: 8,
            uploads_per_tree: 4,
        },
    )?);
    let owner = PeerId::from_digest([1; 32]);
    let ticket = Ticket([0; 32]);
    let declaration = manifest.clone();
    measure("worker ingress cold offer", 1, metadata, || {
        let offer = service.offer(ticket, owner, declaration)?;
        ensure!(offer.id == id && offer.missing.len() == payloads.len());
        Ok(())
    })?;
    let declaration = manifest.clone();
    measure("worker ingress pending replay", 1, metadata, || {
        let offer = service.offer(ticket, owner, declaration)?;
        ensure!(offer.id == id && offer.missing.len() == payloads.len());
        Ok(())
    })?;
    measure(
        "worker ingress upload and durable commit",
        1,
        metadata,
        || {
            for (blob, bytes) in &payloads {
                ensure!(service.upload_reader(
                    ticket,
                    owner,
                    *blob,
                    BlobEncoding::Raw,
                    bytes.as_slice()
                )?);
            }
            ensure!(runtime.block_on(service.commit(ticket))? == id);
            Ok(())
        },
    )?;
    let declaration = manifest.clone();
    measure("worker ingress ready replay", 1, metadata, || {
        ensure!(
            service
                .offer(ticket, owner, declaration)?
                .missing
                .is_empty()
        );
        ensure!(runtime.block_on(service.commit(ticket))? == id);
        Ok(())
    })?;
    let declaration = manifest.clone();
    let warm_ticket = Ticket([1; 32]);
    measure("worker ingress warm offer and commit", 1, metadata, || {
        ensure!(
            service
                .offer(warm_ticket, owner, declaration)?
                .missing
                .is_empty()
        );
        ensure!(runtime.block_on(service.commit(warm_ticket))? == id);
        Ok(())
    })?;
    measure_concurrent_worker_ingress(&service, owner, &manifest, id, metadata)?;
    let lease = store.lookup_tree(id)?.context("durable input missing")?;
    ensure!(lease.manifest() == &manifest);
    for (blob, bytes) in &payloads {
        let mut actual = Vec::new();
        std::io::Read::read_to_end(&mut lease.open_blob(blob.id)?, &mut actual)?;
        ensure!(&actual == bytes);
    }
    Ok(())
}

fn measure_concurrent_worker_ingress(
    service: &sccache_build::TreeIngress,
    owner: PeerId,
    manifest: &TreeManifest,
    id: TreeId,
    metadata: u64,
) -> Result<()> {
    use sccache_build::wire::Ticket;
    const CONCURRENT: u8 = 8;
    let declarations = (2..2 + CONCURRENT)
        .map(|i| (Ticket([i; 32]), manifest.clone()))
        .collect::<Vec<_>>();
    measure(
        "worker ingress concurrent warm offers",
        usize::from(CONCURRENT),
        metadata,
        || {
            std::thread::scope(|scope| {
                let tasks = declarations
                    .into_iter()
                    .map(|(ticket, declaration)| {
                        scope.spawn(move || {
                            let offer = service.offer(ticket, owner, declaration)?;
                            ensure!(offer.id == id && offer.missing.is_empty());
                            Ok::<_, anyhow::Error>(())
                        })
                    })
                    .collect::<Vec<_>>();
                for task in tasks {
                    task.join()
                        .map_err(|_| anyhow::anyhow!("ingress benchmark worker panicked"))??;
                }
                Ok(())
            })
        },
    )
}
