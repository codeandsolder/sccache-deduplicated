//! Metadata-only, cross-executor digest memo. All bytes are read in the
//! credential-isolated executor. The root supervisor inspects only duplicated
//! open file descriptors, never a requester-supplied pathname.
use super::{
    frame, peer, probe_artifact,
    probe_store::{MAX_ENTRY_BYTES, MAX_PENDING_PROBES, ProbeLease, ProbeStore, Update},
    read_sync_frame,
};
use crate::build_runtime::descriptor_wire::{self, Mode};
use crate::build_runtime::{
    BlobRef, ContentId, DescriptorDigestProvider, DescriptorMemo, DescriptorMiss, FileVersion,
    MAX_DESCRIPTOR_BATCH, MetadataClock, SourceDigestCache,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

/// A catalog generation is identified by the actual open regular file, not
/// just its pathname or modification time.
#[derive(PartialEq, Eq)]
pub(super) struct CatalogVersion {
    path: PathBuf,
    inode: FileVersion,
}

impl CatalogVersion {
    fn new(path: PathBuf, metadata: &fs::Metadata) -> Self {
        Self {
            path,
            inode: FileVersion::from(metadata),
        }
    }
}

struct CatalogSnapshot {
    clock: MetadataClock,
    versions: Vec<CatalogVersion>,
    cache: Arc<SourceDigestCache>,
}

/// Catalog paths are supervisor-owned configuration, never peer input.
/// Keep one decoded immutable generation and observe it at most once per
/// broker connection that actually needs a catalog.
pub(super) struct Catalogs {
    paths: Vec<PathBuf>,
    current: Mutex<Option<CatalogSnapshot>>,
}

impl Catalogs {
    pub(super) const fn new(paths: Vec<PathBuf>) -> Self {
        Self {
            paths,
            current: Mutex::new(None),
        }
    }

    pub(super) fn snapshot(&self) -> Result<Arc<SourceDigestCache>> {
        self.snapshot_with(open_trusted_catalog)
    }

    fn snapshot_with(
        &self,
        open: impl Fn(&Path) -> Result<(CatalogVersion, File)>,
    ) -> Result<Arc<SourceDigestCache>> {
        let mut current = self
            .current
            .lock()
            .map_err(|_| anyhow::anyhow!("catalog snapshot lock poisoned"))?;
        let clock = MetadataClock::capture();
        let (versions, files): (Vec<_>, Vec<_>) = self
            .paths
            .iter()
            .filter_map(|path| match open(path) {
                Ok((version, file)) => Some((version, (path.clone(), file))),
                Err(error) => {
                    debug!(
                        "Ignoring unavailable installation catalog {}: {error:#}",
                        path.display()
                    );
                    None
                }
            })
            .unzip();
        // A newly published catalog can still be rewritten within the same
        // timestamp tick. Never admit such a generation into the persistent
        // metadata memo, even if a later observation would make it mature.
        let reusable = versions.iter().all(|version| version.inode.is_mature());
        if reusable
            && let Some(clock) = clock
            && let Some(snapshot) = current.as_ref()
            && clock.accepts(snapshot.clock)
            && snapshot.versions == versions
        {
            return Ok(Arc::clone(&snapshot.cache));
        }
        let cache = Arc::new(SourceDigestCache::default().with_catalog_files(files));
        *current = clock
            .filter(|clock| reusable && clock.is_current())
            .map(|clock| CatalogSnapshot {
                clock,
                versions,
                cache: Arc::clone(&cache),
            });
        drop(current);
        Ok(cache)
    }
}

pub(super) fn open_trusted_catalog(path: &Path) -> Result<(CatalogVersion, File)> {
    let canonical = path.canonicalize()?;
    for ancestor in canonical.ancestors().skip(1) {
        let metadata = fs::metadata(ancestor)?;
        ensure!(
            metadata.is_dir() && super::root_owned(&metadata),
            "installation catalog has a writable or untrusted ancestor"
        );
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&canonical)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && super::root_owned(&metadata),
        "installation catalog must be a root-owned regular file"
    );
    Ok((CatalogVersion::new(canonical, &metadata), file))
}

fn scope(peer: &peer::PeerContext) -> Result<ContentId> {
    let mount = peer.mount.metadata()?;
    let root = peer.root.metadata()?;
    let pid = peer.pid_namespace.metadata()?;
    let credentials = &peer.credentials;
    Ok(ContentId(sccache_binary_codec::encoding().digest(
        b"sccache-authenticated-file-scope-v1\0",
        &(
            credentials.uid,
            credentials.gid,
            &credentials.groups,
            mount.dev(),
            mount.ino(),
            root.dev(),
            root.ino(),
            pid.dev(),
            pid.ino(),
        ),
    )?))
}

/// One bounded broker index and CAS retention backend for all authenticated
/// preparation scopes on the managed daemon, including its own local memo.
pub(in crate::server) struct Broker {
    memo: DescriptorMemo,
    catalogs: Catalogs,
    probes: Arc<ProbeStore>,
}

#[derive(Clone, Copy)]
pub(in crate::server) struct Scope {
    files: ContentId,
    probes: ContentId,
    facts: ContentId,
    planner_only: bool,
}

impl Scope {
    pub(super) fn capture(peer: &peer::PeerContext) -> Result<Self> {
        let files = scope(peer)?;
        let probes = ContentId::of(
            &sccache_binary_codec::encoding().encode(&(files, peer.credentials.umask))?,
        );
        // A compiler fact of admitted immutable code is independent of the
        // submitting mount/PID namespace. Keep the existing credential
        // boundary and the daemon's host-local lifetime.
        let credentials = &peer.credentials;
        let facts = ContentId(sccache_binary_codec::encoding().digest(
            b"sccache-host-compiler-facts-v1",
            &(credentials.uid, credentials.gid, &credentials.groups),
        )?);
        Ok(Self {
            files,
            probes,
            facts,
            planner_only: false,
        })
    }

    /// Public Cargo planning keeps a separate UID/namespace-bound memo and
    /// never grants the descriptor service of an authenticated executor.
    pub(in crate::server) fn planner(peer: &peer::Peer) -> Result<Self> {
        let mut scope = Self::capture(&peer.context)?;
        let separate = |id: ContentId| {
            sccache_binary_codec::encoding()
                .digest(b"shared-public-rust-planner-v1", &id)
                .map(ContentId)
        };
        scope.probes = separate(scope.probes)?;
        scope.facts = separate(scope.facts)?;
        scope.planner_only = true;
        Ok(scope)
    }

    /// The ordinary daemon serves caller-owned preparation only for its
    /// own effective UID. The kernel supplies namespace and group identity;
    /// never accept caller-supplied scope data or an unauthenticated TCP peer.
    pub(in crate::server) fn ordinary(socket: &tokio::net::UnixStream) -> Result<Self> {
        let peer =
            peer::PeerContext::capture(socket, |uid| uid == rustix::process::geteuid().as_raw())?;
        Self::capture(&peer)
    }
}

impl Broker {
    pub(in crate::server) fn new(
        catalogs: Vec<PathBuf>,
        store: Option<crate::build_runtime::NativeStore>,
    ) -> Self {
        Self {
            memo: DescriptorMemo::default(),
            catalogs: Catalogs::new(catalogs),
            probes: Arc::new(ProbeStore::with_store(store)),
        }
    }

    #[cfg(feature = "dist-server")]
    pub(in crate::server) fn managed(
        catalogs: Vec<PathBuf>,
        store: crate::build_runtime::NativeStore,
        mounts: &[crate::config::InstallationMountConfig],
    ) -> Result<Self> {
        let installations = super::installations::Installations::load(&store, mounts)?;
        Ok(Self {
            memo: DescriptorMemo::default(),
            catalogs: Catalogs::new(catalogs),
            probes: Arc::new(ProbeStore::with_store(Some(store)).with_installations(installations)),
        })
    }

    #[cfg(all(
        feature = "dist-server",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(in crate::server) fn local_probes(&self) -> Arc<ProbeStore> {
        Arc::clone(&self.probes)
    }

    #[cfg(feature = "dist-server")]
    pub(in crate::server) fn acquire_rust_toolchain(
        &self,
        client: &crate::compiler::NativeCompilerClient,
        request: &crate::rust_toolchain::ReleaseRequest,
        offline: bool,
    ) -> Result<super::installations::rust::RustMountLease> {
        let store = self
            .probes
            .artifact_store()
            .context("managed toolchain CAS unavailable")?;
        self.probes.installations.rust.acquire(
            store,
            &client.connect_http()?,
            request,
            offline,
            std::time::Duration::from_secs(client.namespace_policy().renewal_interval_secs),
        )
    }

    pub(in crate::server) fn serve(&self, stream: UnixStream, scope: Scope) -> Result<()> {
        if scope.planner_only {
            let timeout = sccache_timing::timeouts().ipc_inactivity();
            stream.set_read_timeout(Some(timeout))?;
            stream.set_write_timeout(Some(timeout))?;
        }
        serve_scoped(
            stream,
            scope,
            &self.memo,
            || self.catalogs.snapshot(),
            &self.probes,
        )
    }
}

fn send_descriptors(stream: &UnixStream, files: &[&File]) -> Result<()> {
    let count = u8::try_from(files.len())?;
    descriptor_wire::send(stream, &[count], files, Mode::Blocking)
}

/// The private executor and its broker are launched by the same binary.
/// A probe lookup and publication are distinct exchanges on their channel.
#[derive(serde::Serialize, serde::Deserialize)]
enum ProbeRequest {
    Begin {
        key: [u8; 32],
        host_fact: bool,
    },
    Complete {
        ticket: u64,
        update: Update,
    },
    BeginArtifact {
        key: [u8; 32],
        host_fact: bool,
    },
    PublishArtifact {
        ticket: u64,
    },
    InstallationRoot,
    InstallationBlob {
        generation: super::installations::Generation,
        blob: BlobRef,
    },
    InstallationLibraries {
        generation: super::installations::Generation,
        trees: Vec<crate::build_runtime::TreeId>,
    },
    InstallationEntries {
        generation: super::installations::Generation,
        paths: Vec<crate::build_runtime::TreePath>,
    },
    InstallationSubtree {
        generation: super::installations::Generation,
        root: crate::build_runtime::TreePath,
        direct: bool,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ProbeOffer<T> {
    ticket: Option<u64>,
    candidate: Option<T>,
}

enum MemoRequest {
    Descriptors(Vec<File>),
    Probe(ProbeRequest),
}

fn receive_request(stream: &mut UnixStream) -> Result<Option<MemoRequest>> {
    let mut marker = [0];
    let (bytes, files) = descriptor_wire::receive(&*stream, &mut marker, Mode::Blocking)?;
    if bytes == 0 {
        ensure!(files.is_empty(), "unexpected descriptor on EOF");
        return Ok(None);
    }
    if marker[0] == 0 {
        ensure!(files.is_empty(), "probe request must not carry descriptors");
        return Ok(Some(MemoRequest::Probe(read_sync_frame(stream)?)));
    }
    ensure!(
        !files.is_empty()
            && files.len() <= MAX_DESCRIPTOR_BATCH
            && usize::from(marker[0]) == files.len(),
        "invalid descriptor message"
    );
    Ok(Some(MemoRequest::Descriptors(files)))
}

#[cfg(test)]
fn receive_descriptors(stream: &UnixStream) -> Result<Option<Vec<File>>> {
    let mut stream = stream.try_clone()?;
    match receive_request(&mut stream)? {
        None => Ok(None),
        Some(MemoRequest::Descriptors(files)) => Ok(Some(files)),
        Some(MemoRequest::Probe(_)) => anyhow::bail!("unexpected probe request"),
    }
}

type Reply<T> = std::result::Result<T, String>;

fn reply<T: serde::Serialize>(stream: &mut UnixStream, result: Result<T>) -> Result<()> {
    stream.write_all(&frame(&result.map_err(|error| format!("{error:#}")))?)?;
    Ok(())
}

struct CatalogSession<F> {
    load: F,
    snapshot: Option<Arc<SourceDigestCache>>,
}

impl<F: Fn() -> Result<Arc<SourceDigestCache>>> CatalogSession<F> {
    fn get(&mut self) -> &SourceDigestCache {
        self.snapshot.get_or_insert_with(|| {
            (self.load)().unwrap_or_else(|error| {
                warn!("Installation catalog snapshot unavailable: {error:#}");
                Arc::default()
            })
        })
    }
}

#[derive(Default)]
struct DigestStats {
    hits: u64,
    bytes: u64,
    attested_hits: u64,
    attested_bytes: u64,
}

#[cfg(test)]
fn serve(
    stream: UnixStream,
    files: ContentId,
    memo: &DescriptorMemo,
    load_catalogs: impl Fn() -> Result<Arc<SourceDigestCache>>,
    probes_scope: ContentId,
    facts: ContentId,
    probes: &ProbeStore,
) -> Result<()> {
    let scope = Scope {
        files,
        probes: probes_scope,
        facts,
        planner_only: false,
    };
    serve_scoped(stream, scope, memo, load_catalogs, probes)
}

fn serve_scoped(
    mut stream: UnixStream,
    scope: Scope,
    memo: &DescriptorMemo,
    load_catalogs: impl Fn() -> Result<Arc<SourceDigestCache>>,
    probes: &ProbeStore,
) -> Result<()> {
    let mut stats = DigestStats::default();
    let mut catalogs = CatalogSession {
        load: load_catalogs,
        snapshot: None,
    };
    let mut pending = BTreeMap::new();
    let mut artifacts: BTreeMap<u64, ProbeLease<'_>> = BTreeMap::new();
    let mut next_ticket = 0_u64;
    let mut installations = std::collections::BTreeSet::new();
    while let Some(request) = receive_request(&mut stream)? {
        match request {
            MemoRequest::Descriptors(files) => {
                ensure!(
                    !scope.planner_only,
                    "public planner does not serve file descriptors"
                );
                serve_descriptors(
                    &mut stream,
                    scope.files,
                    memo,
                    &mut catalogs,
                    files,
                    &mut stats,
                )?;
            }
            MemoRequest::Probe(ProbeRequest::InstallationRoot) => {
                offer_installation(&mut stream, probes, &mut installations, scope.planner_only)?;
            }
            MemoRequest::Probe(ProbeRequest::InstallationBlob { generation, blob }) => {
                send_installation_blob(&mut stream, probes, &installations, generation, blob)?;
            }
            MemoRequest::Probe(ProbeRequest::InstallationLibraries { generation, trees }) => {
                send_installation_libraries(
                    &mut stream,
                    probes,
                    &installations,
                    generation,
                    &trees,
                )?;
            }
            MemoRequest::Probe(ProbeRequest::InstallationEntries { generation, paths }) => {
                send_installation_entries(&mut stream, probes, &installations, generation, &paths)?;
            }
            MemoRequest::Probe(ProbeRequest::InstallationSubtree {
                generation,
                root,
                direct,
            }) => {
                send_installation_subtree(
                    &mut stream,
                    probes,
                    &installations,
                    generation,
                    &root,
                    direct,
                )?;
            }
            MemoRequest::Probe(ProbeRequest::Begin { key, host_fact }) => {
                offer_probe(
                    &mut stream,
                    probes,
                    if host_fact { scope.facts } else { scope.probes },
                    key,
                    &mut pending,
                    &mut next_ticket,
                    artifacts.len(),
                )?;
            }
            MemoRequest::Probe(ProbeRequest::Complete { ticket, update }) => {
                let result = finish_probe_publication(ticket, update, &mut pending, &mut artifacts);
                reply(&mut stream, result)?;
            }
            MemoRequest::Probe(ProbeRequest::BeginArtifact { key, host_fact }) => {
                offer_artifact(
                    &mut stream,
                    probes,
                    if host_fact { scope.facts } else { scope.probes },
                    key,
                    &mut artifacts,
                    &mut next_ticket,
                    pending.len(),
                )?;
            }
            MemoRequest::Probe(ProbeRequest::PublishArtifact { ticket }) => {
                publish_artifact(&mut stream, probes, &mut artifacts, ticket)?;
            }
        }
    }
    debug!(
        "shared toolchain memo: reused {} files ({} bytes), attested {} files ({} bytes)",
        stats.hits, stats.bytes, stats.attested_hits, stats.attested_bytes
    );
    Ok(())
}

fn finish_probe_publication(
    ticket: u64,
    update: Update,
    pending: &mut BTreeMap<u64, ProbeLease<'_>>,
    artifacts: &mut BTreeMap<u64, ProbeLease<'_>>,
) -> Result<()> {
    if let Some(lease) = pending.remove(&ticket) {
        lease.complete(update)
    } else if let Some(lease) = artifacts.remove(&ticket) {
        ensure!(
            !matches!(update, Update::Publish(_) | Update::PublishImmutable(_)),
            "inline publication for artifact ticket"
        );
        lease.complete(update)
    } else {
        Err(anyhow::anyhow!("unknown probe publication ticket"))
    }
}

fn publish_artifact(
    stream: &mut UnixStream,
    probes: &ProbeStore,
    artifacts: &mut BTreeMap<u64, ProbeLease<'_>>,
    ticket: u64,
) -> Result<()> {
    // Consume exactly one passed descriptor before replying.
    let file = receive_artifact_file(stream)?;
    let result = (|| {
        let lease = artifacts
            .remove(&ticket)
            .ok_or_else(|| anyhow::anyhow!("unknown artifact ticket"))?;
        let store = probes
            .artifact_store()
            .ok_or_else(|| anyhow::anyhow!("artifact store unavailable"))?;
        let update = probe_artifact::publish(store, &file).unwrap_or_else(|error| {
            debug!("could not retain compiler observation: {error:#}");
            Update::Discard
        });
        lease.complete(update)
    })();
    reply(stream, result)
}

fn offer_installation(
    stream: &mut UnixStream,
    probes: &ProbeStore,
    admitted: &mut std::collections::BTreeSet<super::installations::Generation>,
    planner_only: bool,
) -> Result<()> {
    let root = receive_artifact_file(stream)?;
    let generation = super::installations::identity(&root)?;
    let mounted = if planner_only {
        probes.installations.planner_rust(generation)?
    } else {
        probes.installations.admit(&root, probes.artifact_store())?
    };
    if let Some(mounted) = mounted {
        admitted.insert(generation);
        reply(stream, Ok(Some(generation)))?;
        send_descriptors(stream, &[mounted.encoded()])
    } else {
        reply(stream, Ok(None::<super::installations::Generation>))
    }
}

fn admitted_installation(
    probes: &ProbeStore,
    admitted: &std::collections::BTreeSet<super::installations::Generation>,
    generation: super::installations::Generation,
) -> Result<Arc<super::installations::Mounted>> {
    ensure!(
        admitted.contains(&generation),
        "installation generation not admitted on this connection"
    );
    probes
        .installations
        .get(generation)?
        .context("installation generation expired")
}

fn send_installation_entries(
    stream: &mut UnixStream,
    probes: &ProbeStore,
    admitted: &std::collections::BTreeSet<super::installations::Generation>,
    generation: super::installations::Generation,
    paths: &[crate::build_runtime::TreePath],
) -> Result<()> {
    let result = admitted_installation(probes, admitted, generation).and_then(|mount| {
        ensure!(
            !paths.is_empty() && paths.len() <= MAX_DESCRIPTOR_BATCH,
            "invalid installation entry batch"
        );
        Ok(mount.entries(paths))
    });
    reply(stream, result)
}

fn send_installation_subtree(
    stream: &mut UnixStream,
    probes: &ProbeStore,
    admitted: &std::collections::BTreeSet<super::installations::Generation>,
    generation: super::installations::Generation,
    root: &crate::build_runtime::TreePath,
    direct: bool,
) -> Result<()> {
    let result = admitted_installation(probes, admitted, generation)
        .and_then(|mount| probe_artifact::encode(&mount.subtree(root, direct)));
    match result {
        Ok(file) => {
            reply(stream, Ok(()))?;
            send_descriptors(stream, &[&file])
        }
        Err(error) => reply::<()>(stream, Err(error)),
    }
}

fn send_installation_blob(
    stream: &mut UnixStream,
    probes: &ProbeStore,
    admitted: &std::collections::BTreeSet<super::installations::Generation>,
    generation: super::installations::Generation,
    blob: BlobRef,
) -> Result<()> {
    match admitted_installation(probes, admitted, generation).and_then(|mount| mount.open(blob)) {
        Ok((file, encoding)) => {
            reply(stream, Ok(encoding as u8))?;
            send_descriptors(stream, &[&file])
        }
        Err(error) => reply::<u8>(stream, Err(error)),
    }
}

fn send_installation_libraries(
    stream: &mut UnixStream,
    probes: &ProbeStore,
    admitted: &std::collections::BTreeSet<super::installations::Generation>,
    generation: super::installations::Generation,
    trees: &[crate::build_runtime::TreeId],
) -> Result<()> {
    let result = admitted_installation(probes, admitted, generation).and_then(|mount| {
        ensure!(
            !trees.is_empty() && trees.len() <= MAX_DESCRIPTOR_BATCH,
            "invalid installation library batch"
        );
        Ok(mount)
    });
    match result {
        Ok(mount) => match mount.library_files(trees) {
            Ok(files) => {
                reply(stream, Ok(()))?;
                send_descriptors(stream, &files)
            }
            Err(error) => reply::<()>(stream, Err(error)),
        },
        Err(error) => reply::<()>(stream, Err(error)),
    }
}

fn offer_probe<'a>(
    stream: &mut UnixStream,
    probes: &'a ProbeStore,
    scope: ContentId,
    key: [u8; 32],
    pending: &mut BTreeMap<u64, ProbeLease<'a>>,
    next_ticket: &mut u64,
    other_pending: usize,
) -> Result<()> {
    // All outstanding leases are charged against the same global store.
    // Bound per-connection metadata as well, including producer-only leases.
    let lease = if pending.len().saturating_add(other_pending) < MAX_PENDING_PROBES {
        match probes.begin(scope, key, pending.is_empty() && other_pending == 0) {
            Ok(lease) => lease,
            Err(error) => return reply::<ProbeOffer<&serde_bytes::Bytes>>(stream, Err(error)),
        }
    } else {
        None
    };
    let Some(lease) = lease else {
        return reply(
            stream,
            Ok(ProbeOffer::<&serde_bytes::Bytes> {
                ticket: None,
                candidate: None,
            }),
        );
    };
    let ticket = *next_ticket;
    *next_ticket = next_ticket
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("probe publication ticket exhausted"))?;
    reply(
        stream,
        Ok(ProbeOffer {
            ticket: Some(ticket),
            candidate: lease.candidate().map(serde_bytes::Bytes::new),
        }),
    )?;
    pending.insert(ticket, lease);
    Ok(())
}

fn receive_artifact_file(stream: &UnixStream) -> Result<File> {
    let mut marker = [0];
    let (bytes, mut files) = descriptor_wire::receive(stream, &mut marker, Mode::Blocking)?;
    ensure!(
        bytes == 1 && marker[0] == 1 && files.len() == 1,
        "invalid observation descriptor"
    );
    files
        .pop()
        .ok_or_else(|| anyhow::anyhow!("missing observation descriptor"))
}

fn offer_artifact<'a>(
    stream: &mut UnixStream,
    probes: &'a ProbeStore,
    scope: ContentId,
    key: [u8; 32],
    pending: &mut BTreeMap<u64, ProbeLease<'a>>,
    next_ticket: &mut u64,
    other_pending: usize,
) -> Result<()> {
    let Some(store) = probes.artifact_store() else {
        return reply(
            stream,
            Ok(ProbeOffer::<probe_artifact::Reference> {
                ticket: None,
                candidate: None,
            }),
        );
    };
    let lease = if pending.len().saturating_add(other_pending) < MAX_PENDING_PROBES {
        probes.begin(
            probe_artifact::scope(scope),
            key,
            pending.is_empty() && other_pending == 0,
        )?
    } else {
        None
    };
    let Some(lease) = lease else {
        return reply(
            stream,
            Ok(ProbeOffer::<probe_artifact::Reference> {
                ticket: None,
                candidate: None,
            }),
        );
    };
    let candidate = lease.candidate().and_then(|bytes| {
        probe_artifact::load(store, bytes).unwrap_or_else(|error| {
            debug!("retained compiler observation unavailable: {error:#}");
            None
        })
    });
    let ticket = *next_ticket;
    *next_ticket = next_ticket
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("probe publication ticket exhausted"))?;
    reply(
        stream,
        Ok(ProbeOffer {
            ticket: Some(ticket),
            candidate: candidate.as_ref().map(|artifact| artifact.reference),
        }),
    )?;
    if let Some(artifact) = candidate {
        send_descriptors(stream, &[&artifact.file])?;
    }
    pending.insert(ticket, lease);
    Ok(())
}

fn serve_descriptors(
    stream: &mut UnixStream,
    scope: ContentId,
    memo: &DescriptorMemo,
    catalogs: &mut CatalogSession<impl Fn() -> Result<Arc<SourceDigestCache>>>,
    files: Vec<File>,
    stats: &mut DigestStats,
) -> Result<()> {
    // Labels are raw Unix pathname bytes, not UTF-8. Never open them
    // in this namespace; only inspect the transferred descriptors.
    let paths: Vec<Vec<u8>> = read_sync_frame(stream)?;
    ensure!(paths.len() == files.len(), "descriptor path count mismatch");
    let mut pending = Vec::new();
    let mut outcomes = Vec::with_capacity(files.len());
    let probes = memo.probe_batch(scope, &files)?;
    for ((file, probe), path) in files.into_iter().zip(probes).zip(paths) {
        match probe {
            Ok((probe, value)) => {
                if let Some(blob) = value {
                    stats.hits = stats.hits.saturating_add(1);
                    stats.bytes = stats.bytes.saturating_add(blob.size);
                    outcomes.push(Ok(Some(blob)));
                    continue;
                }
                let path = Path::new(std::ffi::OsStr::from_bytes(&path));
                match probe.attested(catalogs.get(), path, &file) {
                    Ok(Some(blob)) => {
                        stats.attested_hits = stats.attested_hits.saturating_add(1);
                        stats.attested_bytes = stats.attested_bytes.saturating_add(blob.size);
                        outcomes.push(Ok(Some(blob)));
                    }
                    Ok(None) => {
                        // Hold the original descriptor until publication.
                        pending.push((file, probe));
                        outcomes.push(Ok(None));
                    }
                    Err(error) => outcomes.push(Err(format!("{error:#}"))),
                }
            }
            Err(error) => outcomes.push(Err(format!("{error:#}"))),
        }
    }
    stream.write_all(&frame(&outcomes)?)?;
    if !pending.is_empty() {
        let publications: Vec<Option<BlobRef>> = read_sync_frame(stream)?;
        ensure!(
            publications.len() == pending.len(),
            "descriptor publication count mismatch"
        );
        let result = pending
            .into_iter()
            .zip(publications)
            .try_for_each(|((file, probe), blob)| {
                blob.map_or(Ok(()), |blob| memo.remember(&probe, &file, blob))
            });
        reply(stream, result)?;
    }
    Ok(())
}

fn local_digests(count: usize, resolve: &mut DescriptorMiss<'_>) -> Result<Vec<BlobRef>> {
    (0..count).map(resolve).collect()
}

/// The authenticated channel serves descriptor digests and probe records.
/// Only individual exchanges hold the stream lock; probe work does not.
#[derive(Clone)]
pub struct MemoTransport {
    stream: Arc<Mutex<Option<UnixStream>>>,
    host_fact: bool,
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
struct PendingProbe<'a> {
    transport: &'a MemoTransport,
    ticket: Option<u64>,
    has_candidate: bool,
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl PendingProbe<'_> {
    fn complete(&mut self, update: Update) {
        if let Some(ticket) = self.ticket.take()
            && let Err(error) = self
                .transport
                .probe_exchange::<()>(&ProbeRequest::Complete { ticket, update })
        {
            warn!("shared compiler probe publication unavailable: {error:#}");
        }
    }
}

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl Drop for PendingProbe<'_> {
    fn drop(&mut self) {
        // Cancellation/unwinding must release a cold producer without
        // invalidating an existing immutable observation.
        self.complete(if self.has_candidate {
            Update::Keep
        } else {
            Update::Discard
        });
    }
}

impl MemoTransport {
    pub(super) fn new(stream: UnixStream) -> Self {
        Self {
            stream: Arc::new(Mutex::new(Some(stream))),
            host_fact: false,
        }
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn host_facts(&self) -> Self {
        Self {
            stream: Arc::clone(&self.stream),
            host_fact: true,
        }
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn installation(&self, root: &File) -> Result<Option<super::installations::Proof>> {
        use super::installations::{Generation, Index, Proof};
        use crate::build_runtime::{BlobEncoding, BlobReader, ReferenceBlobProvider};
        let result = self
            .exchange(&ProbeRequest::InstallationRoot, |stream| {
                send_descriptors(stream, &[root])?;
                let generation: Reply<Option<Generation>> = read_sync_frame(stream)?;
                let Some(generation) = generation.map_err(anyhow::Error::msg)? else {
                    return Ok(None);
                };
                ensure!(
                    generation == super::installations::identity(root)?,
                    "installation root changed"
                );
                let file = receive_artifact_file(stream)?;
                let index: Index = probe_artifact::decode_sealed(&file)?;
                Ok(Some((generation, index)))
            })?
            .flatten();
        Ok(result.map(|(generation, index)| {
            let transport = self.clone();
            let libraries = self.clone();
            let entries = self.clone();
            let subtrees = self.clone();
            Proof {
                index,
                entries: Arc::new(move |paths| {
                    entries
                        .probe_exchange(&ProbeRequest::InstallationEntries {
                            generation,
                            paths: paths.to_vec(),
                        })?
                        .context("installation entry lease connection unavailable")
                }),
                subtree: Arc::new(move |root, direct| {
                    subtrees
                        .exchange(
                            &ProbeRequest::InstallationSubtree {
                                generation,
                                root: root.clone(),
                                direct,
                            },
                            |stream| {
                                let response: Reply<()> = read_sync_frame(stream)?;
                                response.map_err(anyhow::Error::msg)?;
                                probe_artifact::decode_sealed(&receive_artifact_file(stream)?)
                            },
                        )?
                        .context("installation subtree lease connection unavailable")
                }),
                libraries: Arc::new(move |trees| {
                    libraries.installation_libraries(generation, trees)
                }),
                provider: ReferenceBlobProvider::new(move |blob| {
                    let (file, encoding) = transport
                        .exchange(
                            &ProbeRequest::InstallationBlob { generation, blob },
                            |stream| {
                                let encoding: Reply<u8> = read_sync_frame(stream)?;
                                let encoding =
                                    BlobEncoding::try_from(encoding.map_err(anyhow::Error::msg)?)?;
                                Ok((receive_artifact_file(stream)?, encoding))
                            },
                        )?
                        .ok_or_else(|| {
                            anyhow::anyhow!("installation lease connection unavailable")
                        })?;
                    Ok(if encoding == BlobEncoding::Raw {
                        crate::build_runtime::OpenedBlob::File(file)
                    } else {
                        crate::build_runtime::OpenedBlob::Reader(Box::new(BlobReader::open(
                            file, encoding,
                        )?))
                    })
                }),
            }
        }))
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn installation_libraries(
        &self,
        generation: super::installations::Generation,
        trees: &[crate::build_runtime::TreeId],
    ) -> Result<Vec<crate::build_runtime::RetainedTreeMetadata>> {
        let mut manifests = Vec::with_capacity(trees.len());
        for batch in trees.chunks(MAX_DESCRIPTOR_BATCH) {
            let decoded = self
                .exchange(
                    &ProbeRequest::InstallationLibraries {
                        generation,
                        trees: batch.to_vec(),
                    },
                    |stream| {
                        let response: Reply<()> = read_sync_frame(stream)?;
                        response.map_err(anyhow::Error::msg)?;
                        let mut marker = [0];
                        let (bytes, files) =
                            descriptor_wire::receive(&*stream, &mut marker, Mode::Blocking)?;
                        ensure!(
                            bytes == 1
                                && usize::from(marker[0]) == batch.len()
                                && files.len() == batch.len(),
                            "invalid installation library descriptor batch"
                        );
                        files
                            .iter()
                            .map(probe_artifact::decode_sealed)
                            .collect::<Result<Vec<crate::build_runtime::RetainedTreeMetadata>>>()
                    },
                )?
                .context("installation library lease connection unavailable")?;
            manifests.extend(decoded);
        }
        Ok(manifests)
    }

    /// Reuse the private executor's exact descriptor protocol on a separate
    /// authenticated ordinary Unix connection. The handshake is framed;
    /// after readiness, no ordinary RPCs or buffered reads touch the socket.
    pub(crate) fn connect(addr: &crate::net::SocketAddr) -> Result<Option<Self>> {
        use crate::protocol::{NAMESPACE_PROTOCOL_VERSION, Request, Response};
        let timeout = sccache_timing::timeouts().ipc_inactivity();
        let Some(mut stream) = crate::net::connect_local_unix(addr, timeout)? else {
            return Ok(None);
        };
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        stream.write_all(&frame(&Request::CompilerMemo {
            namespace_protocol: NAMESPACE_PROTOCOL_VERSION,
        })?)?;
        match read_sync_frame::<Response>(&mut stream)? {
            Response::CompilerMemoUnavailable => Ok(None),
            Response::CompilerMemoReady => {
                stream.set_read_timeout(None)?;
                stream.set_write_timeout(None)?;
                Ok(Some(Self::new(stream)))
            }
            other => anyhow::bail!("unexpected compiler memo handshake: {other:?}"),
        }
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn probe_exchange<T: serde::de::DeserializeOwned>(
        &self,
        request: &ProbeRequest,
    ) -> Result<Option<T>> {
        self.exchange(request, |stream| {
            let reply: Reply<T> = read_sync_frame(stream)?;
            reply.map_err(anyhow::Error::msg)
        })
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn exchange<T>(
        &self,
        request: &ProbeRequest,
        exchange: impl FnOnce(&mut UnixStream) -> Result<T>,
    ) -> Result<Option<T>> {
        let mut guard = self
            .stream
            .lock()
            .map_err(|_| anyhow::anyhow!("probe memo channel poisoned"))?;
        let Some(stream) = guard.as_mut() else {
            return Ok(None);
        };
        let exchange = (|| {
            stream.write_all(&[0])?;
            stream.write_all(&frame(request)?)?;
            exchange(stream)
        })();
        match exchange {
            Ok(reply) => Ok(Some(reply)),
            Err(error) => {
                warn!("shared compiler probe memo unavailable: {error:#}");
                *guard = None;
                drop(guard);
                Ok(None)
            }
        }
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn probe<T>(
        &self,
        key: [u8; 32],
        work: impl FnOnce(Option<&[u8]>) -> Result<(T, Update)>,
    ) -> Result<T> {
        let Some(offer) =
            self.probe_exchange::<ProbeOffer<serde_bytes::ByteBuf>>(&ProbeRequest::Begin {
                key,
                host_fact: self.host_fact,
            })?
        else {
            return work(None).map(|(result, _)| result);
        };
        let mut pending = PendingProbe {
            transport: self,
            ticket: offer.ticket,
            has_candidate: offer.candidate.is_some(),
        };
        ensure!(
            offer
                .candidate
                .as_ref()
                .is_none_or(|bytes| bytes.len() <= MAX_ENTRY_BYTES)
                && (!pending.has_candidate || pending.ticket.is_some()),
            "invalid probe offer"
        );
        // No stream or store lock is held while validating or running the
        // compiler. Other queries and descriptor requests can interleave.
        let (result, update) = work(offer.candidate.as_deref().map(AsRef::as_ref))?;
        if pending.ticket.is_none() {
            update.validate(false)?;
        }
        pending.complete(update);
        Ok(result)
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn artifact<T>(
        &self,
        key: [u8; 32],
        work: impl FnOnce(probe_artifact::Offer) -> Result<(T, probe_artifact::ArtifactUpdate)>,
    ) -> Result<T> {
        use probe_artifact::{ArtifactUpdate, Offer};
        let offer = self.exchange(
            &ProbeRequest::BeginArtifact {
                key,
                host_fact: self.host_fact,
            },
            |stream| {
                let offer: Reply<ProbeOffer<probe_artifact::Reference>> = read_sync_frame(stream)?;
                let offer = offer.map_err(anyhow::Error::msg)?;
                let artifact = offer
                    .candidate
                    .map(|reference| {
                        Ok::<_, anyhow::Error>(probe_artifact::Artifact {
                            reference,
                            file: receive_artifact_file(stream)?,
                        })
                    })
                    .transpose()?;
                Ok((offer.ticket, artifact))
            },
        )?;
        let Some((ticket, candidate)) = offer else {
            return work(Offer::Unavailable).map(|(result, _)| result);
        };
        let mut pending = PendingProbe {
            transport: self,
            ticket,
            has_candidate: candidate.is_some(),
        };
        ensure!(
            !pending.has_candidate || pending.ticket.is_some(),
            "unowned artifact offer"
        );
        if pending.ticket.is_none() {
            return work(Offer::Unavailable).map(|(result, _)| result);
        }
        let (result, update) = work(Offer::Retained(candidate))?;
        match update {
            ArtifactUpdate::Keep => pending.complete(Update::Keep),
            ArtifactUpdate::Discard => pending.complete(Update::Discard),
            ArtifactUpdate::Publish(file) => {
                if let Some(ticket) = pending.ticket.take()
                    && let Err(error) =
                        self.exchange(&ProbeRequest::PublishArtifact { ticket }, |stream| {
                            send_descriptors(stream, &[&file])?;
                            let reply: Reply<()> = read_sync_frame(stream)?;
                            reply.map_err(anyhow::Error::msg)
                        })
                {
                    warn!("shared compiler artifact publication unavailable: {error:#}");
                }
            }
        }
        Ok(result)
    }

    pub(crate) fn digest_provider(&self) -> DescriptorDigestProvider {
        let stream = Arc::clone(&self.stream);
        Arc::new(move |files, resolve| {
            ensure!(
                !files.is_empty() && files.len() <= MAX_DESCRIPTOR_BATCH,
                "invalid descriptor digest batch"
            );
            let mut guard = stream
                .lock()
                .map_err(|_| anyhow::anyhow!("descriptor memo channel poisoned"))?;
            let Some(stream) = guard.as_mut() else {
                drop(guard);
                return local_digests(files.len(), resolve);
            };
            let lookup = (|| {
                let descriptors = files.iter().map(|(_, file)| *file).collect::<Vec<_>>();
                let paths = files
                    .iter()
                    .map(|(path, _)| path.as_os_str().as_bytes())
                    .collect::<Vec<_>>();
                let labels = frame(&paths)?;
                send_descriptors(stream, &descriptors)?;
                stream.write_all(&labels)?;
                let outcomes = read_sync_frame::<Vec<Reply<Option<BlobRef>>>>(stream)?;
                ensure!(
                    outcomes.len() == files.len(),
                    "descriptor lookup count mismatch"
                );
                Ok::<_, anyhow::Error>(outcomes)
            })();
            let outcomes = match lookup {
                Ok(outcomes) => outcomes,
                Err(error) => {
                    warn!("shared toolchain memo transport unavailable: {error:#}");
                    *guard = None;
                    drop(guard);
                    return local_digests(files.len(), resolve);
                }
            };
            let mut values = Vec::with_capacity(files.len());
            let mut publications = Vec::new();
            for (index, outcome) in outcomes.into_iter().enumerate() {
                let value = match outcome {
                    Ok(Some(blob)) => Ok(blob),
                    Ok(None) => {
                        let digest = resolve(index);
                        publications.push(digest.as_ref().ok().copied());
                        digest
                    }
                    Err(error) => {
                        debug!("shared toolchain memo unavailable for descriptor: {error}");
                        resolve(index)
                    }
                };
                values.push(value);
            }
            if !publications.is_empty() {
                let acknowledgement = (|| {
                    stream.write_all(&frame(&publications)?)?;
                    read_sync_frame::<Reply<()>>(stream)
                })();
                match acknowledgement {
                    Ok(Ok(())) => (),
                    Ok(Err(error)) => return Err(anyhow::Error::msg(error)),
                    Err(error) => {
                        // The bytes were independently verified under the caller's
                        // credentials; a lost memo publication cannot change them.
                        warn!("shared toolchain memo publication unavailable: {error:#}");
                        *guard = None;
                    }
                }
            }
            drop(guard);
            values.into_iter().collect()
        })
    }
}

#[cfg(test)]
pub fn test_transport(
    scope: ContentId,
    probes: Arc<ProbeStore>,
) -> Result<(MemoTransport, std::thread::JoinHandle<Result<()>>)> {
    test_transport_scopes(scope, scope, probes)
}

#[cfg(test)]
fn test_transport_scopes(
    scope: ContentId,
    facts: ContentId,
    probes: Arc<ProbeStore>,
) -> Result<(MemoTransport, std::thread::JoinHandle<Result<()>>)> {
    let (client, server) = UnixStream::pair()?;
    let thread = std::thread::spawn(move || {
        serve(
            server,
            scope,
            &DescriptorMemo::default(),
            || Ok(Arc::default()),
            scope,
            facts,
            &probes,
        )
    });
    Ok((MemoTransport::new(client), thread))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_planner_rejects_private_descriptor_service() -> Result<()> {
        let (server, client) = UnixStream::pair()?;
        let witness = tempfile::tempfile()?;
        send_descriptors(&client, &[&witness])?;
        drop(client);
        let scope = Scope {
            files: ContentId::of(b"planner-files"),
            probes: ContentId::of(b"planner-probes"),
            facts: ContentId::of(b"planner-facts"),
            planner_only: true,
        };
        let result = serve_scoped(
            server,
            scope,
            &DescriptorMemo::default(),
            || Ok(Arc::default()),
            &ProbeStore::default(),
        );
        let Err(error) = result else {
            anyhow::bail!("public planner accepted a private descriptor request");
        };
        assert_eq!(
            error.to_string(),
            "public planner does not serve file descriptors"
        );
        Ok(())
    }

    use crate::build_runtime::hash_descriptor;
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, sendmsg};
    use std::{io::IoSlice, mem::MaybeUninit, os::fd::AsFd};

    fn request(provider: &DescriptorDigestProvider, files: &[&File]) -> Result<Vec<BlobRef>> {
        let inputs = files
            .iter()
            .map(|file| (Path::new("/test"), *file))
            .collect::<Vec<_>>();
        provider(&inputs, &mut |index| hash_descriptor(files[index]))
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn host_facts_cross_namespaces_but_filesystem_observations_do_not() -> Result<()> {
        let probes = Arc::new(ProbeStore::default());
        let facts = ContentId::of(b"same host account");
        let (one, server_one) =
            test_transport_scopes(ContentId::of(b"container one"), facts, Arc::clone(&probes))?;
        let (two, server_two) =
            test_transport_scopes(ContentId::of(b"container two"), facts, Arc::clone(&probes))?;
        let (other, server_other) = test_transport_scopes(
            ContentId::of(b"container three"),
            ContentId::of(b"other account"),
            probes,
        )?;
        let key = [73; 32];
        one.host_facts().probe(key, |candidate| {
            assert!(candidate.is_none());
            Ok(((), Update::PublishImmutable(b"compiler fact".to_vec())))
        })?;
        two.host_facts().probe(key, |candidate| {
            assert_eq!(candidate, Some(b"compiler fact".as_slice()));
            Ok(((), Update::Keep))
        })?;
        two.probe(key, |candidate| {
            assert!(candidate.is_none());
            Ok(((), Update::Discard))
        })?;
        other.host_facts().probe(key, |candidate| {
            assert!(candidate.is_none());
            Ok(((), Update::Discard))
        })?;
        drop((one, two, other));
        for server in [server_one, server_two, server_other] {
            server.join().expect("memo server panicked")?;
        }
        Ok(())
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn large_artifact_reuses_only_authenticated_scope_across_connections() -> Result<()> {
        use crate::server::shared::probe_artifact::{self, ArtifactUpdate, Offer};
        let root = tempfile::tempdir()?;
        let store = crate::build_runtime::NativeStore::open(root.path())?;
        let probes = Arc::new(ProbeStore::with_store(Some(store)));
        let scope = ContentId::of(b"authenticated artifact owner");
        let other = ContentId::of(b"different caller namespace");
        let key = [93; 32];
        let payload = serde_bytes::ByteBuf::from(vec![42; 9 * 1024 * 1024]);
        let (first, broker) = test_transport(scope, Arc::clone(&probes))?;
        first.artifact(key, |offer| {
            assert!(matches!(offer, Offer::Retained(None)));
            Ok((
                (),
                ArtifactUpdate::Publish(probe_artifact::encode(&payload)?),
            ))
        })?;
        drop(first);
        broker
            .join()
            .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        let (second, broker) = test_transport(scope, Arc::clone(&probes))?;
        second.probe(key, |candidate| {
            assert!(
                candidate.is_none(),
                "artifact reference must not appear in inline memo"
            );
            Ok(((), Update::Publish(vec![1, 2, 3])))
        })?;
        second.artifact(key, |offer| {
            let Offer::Retained(Some(candidate)) = offer else {
                anyhow::bail!("missing CAS artifact");
            };
            let data: serde_bytes::ByteBuf = candidate.decode(&mut || Ok(()))?;
            assert_eq!(data, payload);
            Ok(((), ArtifactUpdate::Keep))
        })?;
        drop(second);
        broker
            .join()
            .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        let (third, broker) = test_transport(other, probes)?;
        third.artifact(key, |offer| {
            assert!(
                matches!(offer, Offer::Retained(None)),
                "cross-scope retained observation disclosed"
            );
            Ok(((), ArtifactUpdate::Discard))
        })?;
        drop(third);
        broker
            .join()
            .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        Ok(())
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn probe_records_survive_private_connection_and_interleave_with_descriptors() -> Result<()> {
        let probes = Arc::new(ProbeStore::default());
        let scope = ContentId::of(b"authenticated caller");
        let key = [42; 32];
        let open = || test_transport(scope, Arc::clone(&probes));
        let (first, broker) = open()?;
        first.probe(key, |candidate| {
            assert!(candidate.is_none());
            Ok(((), Update::Publish(vec![1, 2, 3])))
        })?;
        drop(first);
        broker
            .join()
            .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        let (second, broker) = open()?;
        second.probe(key, |candidate| {
            assert_eq!(candidate, Some([1, 2, 3].as_slice()));
            Ok(((), Update::Keep))
        })?;
        let file = tempfile::tempfile()?;
        assert_eq!(
            request(&second.digest_provider(), &[&file])?,
            [hash_descriptor(&file)?]
        );
        drop(second);
        broker
            .join()
            .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        Ok(())
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn aborted_validator_does_not_evict_retained_record_through_broker() -> Result<()> {
        let probes = Arc::new(ProbeStore::default());
        let scope = ContentId::of(b"authenticated caller");
        let key = [42; 32];
        let (transport, broker) = test_transport(scope, Arc::clone(&probes))?;
        transport.probe(key, |_| Ok(((), Update::Publish(vec![1]))))?;
        let aborted: Result<()> = transport.probe(key, |candidate| {
            assert_eq!(candidate, Some([1].as_slice()));
            anyhow::bail!("caller cancelled")
        });
        assert!(aborted.is_err());
        // Both the broker and daemon-local stores must preserve the same
        // observation on an aborted validation.
        let aborted: Result<()> = probes.transact(scope, key, |candidate| {
            assert_eq!(candidate, Some([1].as_slice()));
            anyhow::bail!("caller cancelled")
        });
        assert!(aborted.is_err());
        transport.probe(key, |candidate| {
            assert_eq!(candidate, Some([1].as_slice()));
            Ok(((), Update::Keep))
        })?;
        drop(transport);
        broker
            .join()
            .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        Ok(())
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn one_broker_interleaves_independent_queries_and_descriptor_requests() -> Result<()> {
        let probes = Arc::new(ProbeStore::default());
        let scope = ContentId::of(b"authenticated caller");
        let (transport, broker) = test_transport(scope, probes)?;
        let first = [1; 32];
        let second = [2; 32];
        transport.probe(first, |candidate| {
            assert!(candidate.is_none());
            transport.probe(second, |other| {
                assert!(other.is_none());
                Ok(((), Update::Publish(vec![2])))
            })?;
            let file = tempfile::tempfile()?;
            assert_eq!(
                request(&transport.digest_provider(), &[&file])?,
                [hash_descriptor(&file)?]
            );
            // Same-channel nested cold queries cannot wait for the outer
            // producer, which needs this channel to publish. Their result
            // must not take ownership of the outer producer's slot.
            transport.probe(first, |other| {
                assert!(other.is_none());
                Ok(((), Update::Publish(vec![3])))
            })?;
            Ok(((), Update::Publish(vec![1])))
        })?;
        for (key, value) in [(first, 1), (second, 2)] {
            transport.probe(key, |candidate| {
                assert_eq!(candidate, Some([value].as_slice()));
                Ok(((), Update::Keep))
            })?;
        }
        drop(transport);
        broker
            .join()
            .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        Ok(())
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn broker_disconnect_releases_unpublished_producer() -> Result<()> {
        let probes = Arc::new(ProbeStore::default());
        let scope = ContentId::of(b"authenticated caller");
        let key = [51; 32];
        let (transport, broker) = test_transport(scope, Arc::clone(&probes))?;
        let offer = transport
            .probe_exchange::<ProbeOffer<serde_bytes::ByteBuf>>(&ProbeRequest::Begin {
                key,
                host_fact: false,
            })?
            .context("broker closed")?;
        assert!(offer.ticket.is_some());
        assert!(offer.candidate.is_none());
        // Simulate executor exit before sending its publication.
        drop(transport);
        broker
            .join()
            .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        let (transport, broker) = test_transport(scope, probes)?;
        transport.probe(key, |candidate| {
            assert!(candidate.is_none());
            Ok(((), Update::Publish(vec![9])))
        })?;
        transport.probe(key, |candidate| {
            assert_eq!(candidate, Some([9].as_slice()));
            Ok(((), Update::Keep))
        })?;
        drop(transport);
        broker
            .join()
            .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        Ok(())
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn retained_probe_is_available_through_independent_brokers_during_validation() -> Result<()> {
        let probes = Arc::new(ProbeStore::default());
        let scope = ContentId::of(b"concurrent authenticated callers");
        let key = [42; 32];
        let (first, broker_a) = test_transport(scope, Arc::clone(&probes))?;
        let (second, broker_b) = test_transport(scope, probes)?;
        first.probe(key, |_| Ok(((), Update::Publish(vec![1]))))?;
        // Keep the first IPC transaction open while a separate executor
        // validates and publishes. A warm reader must never become a miss
        // merely because another executor is still validating its witness.
        first.probe(key, |candidate| {
            assert_eq!(candidate, Some([1].as_slice()));
            second.probe(key, |concurrent| {
                assert_eq!(concurrent, Some([1].as_slice()));
                Ok(((), Update::Keep))
            })?;
            second.probe(key, |concurrent| {
                assert_eq!(concurrent, Some([1].as_slice()));
                Ok(((), Update::Publish(vec![2])))
            })?;
            Ok(((), Update::Discard))
        })?;
        first.probe(key, |candidate| {
            assert_eq!(candidate, Some([2].as_slice()));
            Ok(((), Update::Keep))
        })?;
        drop(first);
        drop(second);
        for broker in [broker_a, broker_b] {
            broker
                .join()
                .map_err(|_| anyhow::anyhow!("memo broker panicked"))??;
        }
        Ok(())
    }

    #[test]
    fn descriptor_transfer_preserves_identity_and_closes_on_exec() -> Result<()> {
        let (sender, receiver) = UnixStream::pair()?;
        let file = tempfile::tempfile()?;
        send_descriptors(&sender, &[&file])?;
        let descriptor = receive_descriptors(&receiver)?
            .context("descriptor batch missing")?
            .pop()
            .context("descriptor missing")?;
        assert_eq!(descriptor.metadata()?.ino(), file.metadata()?.ino());
        assert_eq!(descriptor.metadata()?.dev(), file.metadata()?.dev());
        assert!(rustix::io::fcntl_getfd(&descriptor)?.contains(rustix::io::FdFlags::CLOEXEC));
        drop(sender);
        assert!(receive_descriptors(&receiver)?.is_none());
        Ok(())
    }

    fn prepare_mature_dir(root: &Path, name: &str, files: &[(&str, &[u8])]) -> Result<PathBuf> {
        let dir = root.join(name);
        fs::create_dir(&dir)?;
        for (name, bytes) in files {
            fs::write(dir.join(name), bytes)?;
        }
        Ok(dir)
    }

    #[test]
    fn mature_descriptor_and_catalog_contracts() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mixed = prepare_mature_dir(
            root.path(),
            "mixed",
            &[("a", &[0]), ("b", &[1]), ("c", &[2])],
        )?;
        let scopes = prepare_mature_dir(
            root.path(),
            "scopes",
            &[("tool", b"original"), ("other", b"distinct")],
        )?;
        let snapshots = prepare_mature_dir(
            root.path(),
            "snapshots",
            &[("tool", b"compiler"), ("successor", b"replacement")],
        )?;
        let memo = prepare_mature_dir(root.path(), "memo", &[("tool", b"compiler")])?;
        // All four scenarios need the same real filesystem maturity window.
        std::thread::sleep(std::time::Duration::from_secs(3));
        descriptor_batch_mixed_hits_and_misses_preserve_order(&mixed)
            .context("mixed descriptor batch")?;
        supervisor_attests_across_scopes_without_opening_peer_paths(&scopes)
            .context("cross-scope attestation")?;
        catalog_snapshot_observes_atomic_replacement_and_removal(&snapshots)
            .context("catalog replacement and removal")?;
        ordinary_memo_hits_do_not_observe_catalogs(&memo).context("memo without catalog lookup")?;
        Ok(())
    }

    fn descriptor_batch_mixed_hits_and_misses_preserve_order(dir: &Path) -> Result<()> {
        let paths = [dir.join("a"), dir.join("b"), dir.join("c")];
        let (client, server) = UnixStream::pair()?;
        let scope = ContentId::of(b"test scope");
        let worker = std::thread::spawn(move || {
            serve(
                server,
                scope,
                &DescriptorMemo::default(),
                || Ok(Arc::default()),
                scope,
                scope,
                &ProbeStore::default(),
            )
        });
        let provider = MemoTransport::new(client).digest_provider();
        let first = request(
            &provider,
            &[&File::open(&paths[0])?, &File::open(&paths[1])?],
        )?;
        assert_eq!(
            first,
            [
                BlobRef {
                    id: ContentId::of(&[0]),
                    size: 1
                },
                BlobRef {
                    id: ContentId::of(&[1]),
                    size: 1
                }
            ]
        );
        let files = [
            File::open(&paths[1])?,
            File::open(&paths[2])?,
            File::open(&paths[0])?,
        ];
        let inputs = files
            .iter()
            .map(|file| (Path::new("/test"), file))
            .collect::<Vec<_>>();
        let mut reads = Vec::new();
        let second = provider(&inputs, &mut |index| {
            reads.push(index);
            hash_descriptor(&files[index])
        })?;
        assert_eq!(
            second,
            [
                first[1],
                BlobRef {
                    id: ContentId::of(&[2]),
                    size: 1
                },
                first[0]
            ]
        );
        assert_eq!(reads, [1]);
        assert_eq!(
            provider(&inputs, &mut |_| anyhow::bail!(
                "warm digest unexpectedly requires reading source"
            ))?,
            second
        );
        drop(provider);
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("digest broker panicked"))??;
        Ok(())
    }

    fn supervisor_attests_across_scopes_without_opening_peer_paths(dir: &Path) -> Result<()> {
        use crate::build_runtime::{
            InstallationCatalog, MappedMetadata, MappedTree, TreeMetadata, TreePath,
        };
        use std::os::unix::ffi::OsStrExt;
        let path = dir.join("tool");
        let other_path = dir.join("other");
        let path = path.canonicalize()?;
        let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        mapping.add_file(
            TreePath::new(b"tool".to_vec())?,
            path.clone(),
            MappedMetadata::Normalize(TreeMetadata::COMPILER_DIRECTORY.modified),
        )?;
        let (catalog, report) = InstallationCatalog::from_prepared(&mapping.prepare()?)?;
        assert_eq!(report.verified_files, 1);
        let catalog_path = dir.join("installation.catalog");
        catalog.write(File::create(&catalog_path)?)?;
        let attestations = Arc::new(SourceDigestCache::default().with_catalogs(vec![catalog_path]));
        let memo = Arc::new(DescriptorMemo::default());
        let expected = BlobRef {
            id: ContentId::of(b"original"),
            size: 8,
        };
        for scope in [b"namespace one".as_slice(), b"namespace two".as_slice()] {
            let (client, server) = UnixStream::pair()?;
            let catalog = Arc::clone(&attestations);
            let memo = Arc::clone(&memo);
            let scope = ContentId::of(scope);
            let worker = std::thread::spawn(move || {
                serve(
                    server,
                    scope,
                    &memo,
                    || Ok(Arc::clone(&catalog)),
                    scope,
                    scope,
                    &ProbeStore::default(),
                )
            });
            let provider = MemoTransport::new(client).digest_provider();
            let matching = File::open(&path)?;
            let wrong_label = File::open(&path)?;
            let wrong_file = File::open(&other_path)?;
            // A non-UTF8, nonexistent path label must survive transport but
            // never be opened by the supervisor.
            let nonexistent = Path::new(std::ffi::OsStr::from_bytes(b"/absent-\xff"));
            let inputs = [
                (path.as_path(), &matching),
                (nonexistent, &wrong_label),
                (path.as_path(), &wrong_file),
            ];
            let mut reads = Vec::new();
            let result = provider(&inputs, &mut |index| {
                reads.push(index);
                hash_descriptor(inputs[index].1)
            })?;
            assert_eq!(
                result,
                [
                    expected,
                    expected,
                    BlobRef {
                        id: ContentId::of(b"distinct"),
                        size: 8,
                    }
                ]
            );
            assert_eq!(reads, [1, 2]);
            drop(provider);
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("digest broker panicked"))??;
        }
        assert_eq!(attestations.catalog_hits(), (2, 16));
        modified_descriptor_requires_fresh_digest(&path, &attestations, memo)
    }

    fn modified_descriptor_requires_fresh_digest(
        path: &Path,
        attestations: &Arc<SourceDigestCache>,
        memo: Arc<DescriptorMemo>,
    ) -> Result<()> {
        // A same-size edit invalidates the trusted record. The current
        // descriptor is hashed normally even in a new namespace.
        fs::write(path, b"modified")?;
        let (client, server) = UnixStream::pair()?;
        let catalog = Arc::clone(attestations);
        let worker = std::thread::spawn(move || {
            serve(
                server,
                ContentId::of(b"namespace three"),
                &memo,
                || Ok(Arc::clone(&catalog)),
                ContentId::of(b"namespace three"),
                ContentId::of(b"namespace three"),
                &ProbeStore::default(),
            )
        });
        let provider = MemoTransport::new(client).digest_provider();
        let modified = File::open(path)?;
        let mut reads = 0;
        assert_eq!(
            provider(&[(path, &modified)], &mut |_| {
                reads += 1;
                hash_descriptor(&modified)
            })?[0]
                .id,
            ContentId::of(b"modified")
        );
        assert_eq!(reads, 1);
        drop(provider);
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("digest broker panicked"))??;
        assert_eq!(attestations.catalog_hits(), (2, 16));
        Ok(())
    }

    fn catalog_snapshot_observes_atomic_replacement_and_removal(dir: &Path) -> Result<()> {
        use crate::build_runtime::{
            InstallationCatalog, MappedMetadata, MappedTree, TreeMetadata, TreePath,
        };
        use std::io::Seek;

        let source = dir.join("tool");
        let successor = dir.join("successor");
        let catalog_path = dir.join("catalog");
        let source = source.canonicalize()?;
        let successor = successor.canonicalize()?;
        let make_catalog = |path: &Path| -> Result<_> {
            let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
            mapping.add_file(
                TreePath::new(b"tool".to_vec())?,
                path.to_owned(),
                MappedMetadata::Normalize(TreeMetadata::COMPILER_DIRECTORY.modified),
            )?;
            InstallationCatalog::from_prepared(&mapping.prepare()?)
        };
        let (catalog, _) = make_catalog(&source)?;
        let (next_catalog, _) = make_catalog(&successor)?;
        let catalogs = Catalogs::new(vec![catalog_path.clone()]);
        // Exercise the reload logic as an ordinary test user; production
        // always uses the root-owned file and directory validation.
        let open = |path: &Path| -> Result<_> {
            let file = File::open(path)?;
            let version = CatalogVersion::new(path.to_owned(), &file.metadata()?);
            Ok((version, file))
        };
        let empty = catalogs.snapshot_with(open)?;
        let replacement = tempfile::NamedTempFile::new_in(dir)?;
        catalog.write(replacement.as_file())?;
        replacement.persist(&catalog_path)?;
        let first = catalogs.snapshot_with(open)?;
        let observed = open(&catalog_path)?.0;
        if !observed.inode.is_mature() {
            let fresh = catalogs.snapshot_with(open)?;
            assert!(!Arc::ptr_eq(&first, &fresh), "fresh catalog was memoized");
        }
        let memo = DescriptorMemo::default();
        let file = File::open(&source)?;
        let (probe, _) = memo.probe(ContentId::of(b"scope"), &file)?;
        let blob = probe
            .attested(&first, &source, &file)?
            .context("missing attestation")?;
        assert_eq!(blob.id, ContentId::of(b"compiler"));
        assert!(probe.attested(&empty, &source, &file)?.is_none());
        assert_eq!(
            probe.attested(catalogs.snapshot_with(open)?.as_ref(), &source, &file)?,
            Some(blob)
        );
        let next_file = File::open(&successor)?;
        let (next_probe, _) = memo.probe(ContentId::of(b"scope"), &next_file)?;
        assert!(
            next_probe
                .attested(&first, &successor, &next_file)?
                .is_none()
        );
        let replacement = tempfile::NamedTempFile::new_in(dir)?;
        next_catalog.write(replacement.as_file())?;
        replacement.persist(&catalog_path)?;
        let second = catalogs.snapshot_with(open)?;
        assert!(probe.attested(&second, &source, &file)?.is_none());
        let next_blob = next_probe
            .attested(&second, &successor, &next_file)?
            .context("missing replacement attestation")?;
        assert_eq!(next_blob.id, ContentId::of(b"replacement"));
        fs::remove_file(&catalog_path)?;
        let removed = catalogs.snapshot_with(open)?;
        assert!(probe.attested(&removed, &source, &file)?.is_none());
        assert!(
            next_probe
                .attested(&removed, &successor, &next_file)?
                .is_none()
        );
        // Requests already holding a generation retain their snapshot.
        assert_eq!(probe.attested(&first, &source, &file)?, Some(blob));
        assert_eq!(
            next_probe.attested(&second, &successor, &next_file)?,
            Some(next_blob)
        );
        let mut file = file;
        assert_eq!(file.stream_position()?, 0);
        // A malformed replacement must not inherit the previous catalog.
        fs::write(&catalog_path, b"invalid catalog")?;
        let invalid = catalogs.snapshot_with(open)?;
        assert!(probe.attested(&invalid, &source, &file)?.is_none());
        assert!(
            next_probe
                .attested(&invalid, &successor, &next_file)?
                .is_none()
        );
        Ok(())
    }

    fn ordinary_memo_hits_do_not_observe_catalogs(dir: &Path) -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let path = dir.join("tool");
        let memo = Arc::new(DescriptorMemo::default());
        let observations = Arc::new(AtomicUsize::new(0));
        for expected in [1, 1] {
            let (client, server) = UnixStream::pair()?;
            let memo = Arc::clone(&memo);
            let observations_for_server = Arc::clone(&observations);
            let worker = std::thread::spawn(move || {
                let scope = ContentId::of(b"scope");
                serve(
                    server,
                    scope,
                    &memo,
                    || {
                        observations_for_server.fetch_add(1, Ordering::Relaxed);
                        Ok(Arc::default())
                    },
                    scope,
                    scope,
                    &ProbeStore::default(),
                )
            });
            let provider = MemoTransport::new(client).digest_provider();
            for _ in 0..2 {
                let file = File::open(&path)?;
                assert_eq!(
                    request(&provider, &[&file])?[0].id,
                    ContentId::of(b"compiler")
                );
            }
            drop(provider);
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("digest broker panicked"))??;
            assert_eq!(observations.load(Ordering::Relaxed), expected);
        }
        Ok(())
    }

    #[test]
    fn descriptor_batch_enforces_ancillary_count_and_bounds() -> Result<()> {
        let (sender, receiver) = UnixStream::pair()?;
        let file = tempfile::tempfile()?;
        assert!(send_descriptors(&sender, &[]).is_err());
        assert!(send_descriptors(&sender, &[&file; MAX_DESCRIPTOR_BATCH + 1]).is_err());
        send_descriptors(&sender, &[&file; MAX_DESCRIPTOR_BATCH])?;
        let files = receive_descriptors(&receiver)?.context("missing descriptor batch")?;
        assert_eq!(files.len(), MAX_DESCRIPTOR_BATCH);
        for descriptor in files {
            assert_eq!(descriptor.metadata()?.ino(), file.metadata()?.ino());
            assert!(rustix::io::fcntl_getfd(&descriptor)?.contains(rustix::io::FdFlags::CLOEXEC));
        }
        // A claimed count of two cannot authorize one descriptor.
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let descriptors = [file.as_fd()];
        assert!(control.push(SendAncillaryMessage::ScmRights(&descriptors)));
        assert_eq!(
            sendmsg(
                &sender,
                &[IoSlice::new(&[2])],
                &mut control,
                rustix::net::SendFlags::NOSIGNAL
            )?,
            1
        );
        assert!(receive_descriptors(&receiver).is_err());
        Ok(())
    }

    #[test]
    fn descriptor_transfer_rejects_missing_ancillary_data() -> Result<()> {
        let (mut sender, receiver) = UnixStream::pair()?;
        sender.write_all(b"M")?;
        assert!(receive_descriptors(&receiver).is_err());
        Ok(())
    }
}
