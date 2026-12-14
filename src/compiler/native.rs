//! Connect ordinary compiler discovery to the native execution contract.
//! The scheduler owns results; the client neither initializes nor writes an
//! archive cache. The existing compiler frontends still determine whether
//! a compilation is cacheable and supply its input closure.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};

use crate::{
    build_runtime::{
        ActionMode, Artifact, BlobRef, BuildPath, CommandSpec, CompilerResultIdentity, ContentId,
        DescriptorDigestProvider, ExecutionSpec, InvocationDigests, MAX_DESCRIPTOR_BATCH,
        MappedTree, OutputKind, OutputSpec, PreparedComposition, PreparedNamespace, PreparedTree,
        ReferenceBlobProvider, ResultManifest, SourceDigestCache, TreeEntry, TreeLayer,
        TreeLayerKind, TreeManifest, TreePath, TreeRecipe,
        intermediate_fs::{IntermediateReference, intermediate_reference},
        wire::Ticket,
    },
    client::{SharedConnection, connection_task},
    compiler::FileObjectSource,
    config::{HTTPUrl, NativeClientConfig},
    dist::{
        self,
        native::{NativeBuildResult, NativeCacheClient, broker},
        pkg,
    },
    protocol::{NativeNamespacePolicy, Request, Response},
    server::{
        DistInfo,
        activity::{IntervalKind, TraceInterval},
    },
};

use super::{Compilation, NativePackaging};

#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod driver_probe;
#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use driver_probe::DriverProbe;
#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) use driver_probe::{driver_fact_environment, native_target_environment};
mod provenance_capture;
pub(super) mod runtime_dependencies;

struct DirectEndpoint {
    config: NativeClientConfig,
    scheduler: Option<HTTPUrl>,
    client: Option<NativeCacheClient>,
    intermediates: crate::dist::native::result_session::Registry,
    recovery: std::sync::OnceLock<Arc<crate::dist::native::recovery::Recovery>>,
}

enum Endpoint {
    Direct(Box<DirectEndpoint>),
    Namespace {
        connection: SharedConnection,
        chunk_bytes: usize,
    },
}

pub struct NativeCompilerClient {
    endpoint: Endpoint,
    policy: NativeNamespacePolicy,
    toolchain_digests: Arc<SourceDigestCache>,
    aliases: crate::config::CompilerAliases,
    provenance_directory: Option<PathBuf>,
    preparation: Option<crate::jobserver::remote::RemoteClient>,
    native_descriptors: Option<Arc<crate::dist::native::broker::NativeDescriptors>>,
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    compiler_probes: Arc<super::probe_memo::ProbeMemo>,
}

/// The current compiler namespace cannot represent an actual caller lookup.
#[derive(Debug)]
pub(super) struct RuntimeLiteralConflict(pub(super) PathBuf);

impl std::fmt::Display for RuntimeLiteralConflict {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "runtime caller coordinate requires literal placement: {}",
            self.0.display()
        )
    }
}

impl std::error::Error for RuntimeLiteralConflict {}

/// The mutable source observation memo is owned by exactly one compile
/// request, never by the long-lived direct or namespace client.
#[derive(Clone)]
pub(super) struct NativePreparation {
    client: Arc<NativeCompilerClient>,
    observed: Arc<InvocationDigests>,
    live_link: bool,
    literal_paths: BTreeSet<PathBuf>,
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    selected_driver: Option<Arc<super::wrapper::SelectedDriver>>,
    planned: Option<Arc<crate::build_runtime::CompilerPlanRequest>>,
}

impl NativePreparation {
    pub(super) fn new(client: Arc<NativeCompilerClient>) -> Self {
        Self {
            client,
            observed: Arc::default(),
            live_link: false,
            literal_paths: BTreeSet::new(),
            planned: None,
            #[cfg(all(
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            selected_driver: None,
        }
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn with_selected_driver(
        mut self,
        selected: Option<super::wrapper::SelectedDriver>,
    ) -> Result<Self> {
        if let Some(driver) = &selected {
            driver.verify_live()?;
        }
        self.selected_driver = selected.map(Arc::new);
        Ok(self)
    }

    /// Discover a supporting execution platform before selecting a
    /// compiler serializer's nonrandomized coordinate contract. Lack of
    /// this optional capability must not make an otherwise valid compile
    /// impossible on a fleet restricted by its host kernel.
    pub(super) async fn supports_nonrandomized_address_space(&self) -> bool {
        matches!(
            self.client.status().await,
            DistInfo::SchedulerStatus(_, status)
                if status.nonrandomized_address_space_platforms.contains(&self.client.policy.platform)
        )
    }

    pub(super) const fn literal_paths(&self) -> &BTreeSet<PathBuf> {
        &self.literal_paths
    }

    /// Replan coordinates without discarding physical inode observations.
    /// The memo validates the current descriptor version independently of
    /// the namespace projection and never spans compiler invocations.
    pub(super) fn constrain_literal_path(&mut self, path: PathBuf) -> bool {
        self.literal_paths.insert(path)
    }

    /// One resolver for installed-file fingerprints and compiler dependency
    /// hashing; batch only local inputs and preserve retained leases.
    fn installed_file_identities(
        &self,
        paths: &[PathBuf],
    ) -> Result<Vec<(BlobRef, Option<IntermediateReference>)>> {
        let mut identities = vec![None; paths.len()];
        let mut pending = Vec::new();
        let mut positions = Vec::new();
        let environment = self.managed_environment()?;
        for (index, path) in paths.iter().enumerate() {
            if let Some(environment) = &environment
                && let Some(blob) = environment.file(path)?
            {
                identities[index] = Some((blob, None));
                continue;
            }
            if let Some((_, observation)) =
                crate::build_runtime::intermediate_fs::intermediate_path_observation(path, true)?
            {
                let reference = observation.reference;
                identities[index] = Some((reference.blob, Some(reference)));
            } else {
                positions.push(index);
                pending.push(path.clone());
            }
        }
        for (index, blob) in positions.into_iter().zip(
            self.client
                .toolchain_digests
                .file_digests(&pending, Some(&self.observed))?,
        ) {
            identities[index] = Some((blob, None));
        }
        identities
            .into_iter()
            .map(|identity| identity.context("missing installed digest"))
            .collect()
    }

    pub(super) fn with_plan(
        mut self,
        planned: Option<crate::build_runtime::CompilerPlanRequest>,
    ) -> Self {
        self.planned = planned.map(Arc::new);
        self
    }

    pub(super) fn planned(&self) -> Option<&crate::build_runtime::CompilerPlanRequest> {
        self.planned.as_deref()
    }

    fn registry_layer(
        &self,
        transformer: &dist::PathTransformer,
    ) -> Result<Option<(PreparedTree, TreeLayer)>> {
        let Some(plan) = self.planned() else {
            return Ok(None);
        };
        let Some(reference) = &plan.registry else {
            return Ok(None);
        };
        let source = plan.source.as_path();
        let stem = source
            .file_name()
            .and_then(|name| name.to_str())
            .context("registry source has no package stem")?;
        let tree = match &self.client.endpoint {
            Endpoint::Direct(endpoint) => {
                let group = endpoint
                    .intermediates
                    .get(rustix::process::geteuid().as_raw(), reference.session)?;
                let package = group.retained_package(reference.receipt)?;
                let provider = ReferenceBlobProvider::retained(reference.session, move |blob| {
                    Ok(Box::new(group.read(blob)?))
                });
                package.index.prepare(reference, stem, &provider)?
            }
            Endpoint::Namespace { .. } => {
                let package = crate::dist::native::intermediate::retained_package(reference)?;
                package.prepare(
                    reference,
                    stem,
                    &crate::dist::native::intermediate::session_source(reference.session),
                )?
            }
        };
        let logical = transformer
            .logical_absolute_path(source)
            .context("registry source has no logical placement")?;
        let destination = TreePath::new(
            logical
                .strip_prefix('/')
                .context("registry source must be absolute")?
                .as_bytes()
                .to_vec(),
        )?;
        let layer = TreeLayer {
            tree: tree.id(),
            source: Some(TreePath::new(stem.as_bytes().to_vec())?),
            destination: Some(destination),
            kind: TreeLayerKind::Immutable,
        };
        Ok(Some((tree, layer)))
    }

    pub(super) fn installed_file_digests(&self, paths: &[PathBuf]) -> Result<Vec<BlobRef>> {
        let identities = self.installed_file_identities(paths)?;
        self.client.authorize_references_with_connection(
            identities.iter().filter_map(|(_, reference)| *reference),
            self.live_link,
        )?;
        let digests = identities
            .into_iter()
            .map(|(blob, _)| blob)
            .collect::<Vec<_>>();
        #[cfg(all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if let Some(driver) = &self.selected_driver {
            for (path, blob) in paths.iter().zip(&digests) {
                driver.verify_digest(path, blob.id)?;
            }
        }
        Ok(digests)
    }

    pub(super) fn managed_environment(
        &self,
    ) -> Result<Option<Arc<crate::server::shared::installations::ManagedEnvironment>>> {
        #[cfg(all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        return self.client.compiler_probes().managed_environment();
        #[cfg(not(all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        Ok(None)
    }

    pub(super) fn managed_compiler(&self, executable: &Path) -> Result<Option<ContentId>> {
        let Some(environment) = self.managed_environment()? else {
            return Ok(None);
        };
        Ok(environment
            .compiler(executable)?
            .map(|_| ContentId(environment.id().0)))
    }

    pub(super) async fn qualify_static_probe(
        &self,
        executable: &Path,
        cwd: &Path,
        args: &super::c::ParsedArguments,
        source: &super::static_probe::Source,
        environment: &[(std::ffi::OsString, std::ffi::OsString)],
        pool: &tokio::runtime::Handle,
    ) -> Result<bool> {
        #[cfg(all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            let client = Arc::clone(&self.client);
            let executable = executable.to_owned();
            let cwd = cwd.to_owned();
            let query = super::static_probe::macro_query(args);
            let environment = environment.iter().cloned().collect();
            let bytes = Arc::clone(&source.bytes);
            return super::preparation::blocking(pool, move || {
                let fact = match client.installed_driver_fact(
                    &executable,
                    &cwd,
                    &query,
                    &environment,
                    None,
                ) {
                    Ok(Some(fact)) => fact,
                    Ok(None) => return Ok(false),
                    Err(error) => {
                        debug!("static source qualification unavailable: {error:#}");
                        return Ok(false);
                    }
                };
                Ok(fact.status.success()
                    && fact.stderr.is_empty()
                    && super::static_probe::macros_are_closed(&bytes, &fact.stdout))
            })
            .await?;
        }
        #[cfg(not(all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            let _ = (executable, cwd, args, environment, pool);
            Ok(false)
        }
    }

    pub(super) fn prepare_toolchain_mapping(
        &self,
        mut mapping: MappedTree,
    ) -> Result<PreparedTree> {
        self.omit_environment(&mut mapping)?;
        self.client.prepare_mapping(
            mapping,
            &self.observed,
            self.live_link,
            Some(&self.client.toolchain_digests),
        )
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn installed_tree_memo(&self) -> Arc<super::probe_memo::ProbeMemo> {
        self.client.compiler_probes()
    }

    fn omit_environment(&self, mapping: &mut MappedTree) -> Result<()> {
        if let Some(environment) = self.managed_environment()? {
            let layout = environment.layout()?;
            mapping.omit_environment(|path| layout.entry(path));
        }
        Ok(())
    }

    pub(super) fn prepare_mapping(&self, mut mapping: MappedTree) -> Result<PreparedTree> {
        self.omit_environment(&mut mapping)?;
        self.client
            .prepare_mapping(mapping, &self.observed, self.live_link, None)
    }
}

enum InputIdentity {
    Digest(ContentId),
    Retained(IntermediateReference),
}

fn input_hash_ranges(files: &[PathBuf], sysroot: Option<&Path>) -> Vec<std::ops::Range<usize>> {
    let mut ranges = Vec::new();
    let mut start = 0;
    while start < files.len() {
        let mut end = start + 1;
        if let Some(root) = sysroot.filter(|root| files[start].starts_with(root)) {
            while end < files.len()
                && end - start < MAX_DESCRIPTOR_BATCH
                && files[end].starts_with(root)
            {
                end += 1;
            }
        }
        ranges.push(start..end);
        start = end;
    }
    ranges
}

#[cfg(test)]
#[test]
fn input_hash_ranges_bound_only_installed_toolchain_batches() {
    let root = Path::new("/toolchain");
    let mut files = vec![PathBuf::from("/project/a.rs")];
    files.extend((0..70).map(|index| root.join(index.to_string())));
    files.extend([PathBuf::from("/project/b.rs"), root.join("last")]);
    let ranges = input_hash_ranges(&files, Some(root));
    let mut next = 0;
    let mut installed_batches = 0;
    for range in ranges {
        assert_eq!(range.start, next, "input order and completeness");
        assert!(!range.is_empty());
        let installed = files[range.start].starts_with(root);
        assert!(
            files[range.clone()]
                .iter()
                .all(|path| path.starts_with(root) == installed)
        );
        if installed {
            assert!(range.len() <= MAX_DESCRIPTOR_BATCH);
            installed_batches += 1;
        }
        next = range.end;
    }
    assert_eq!(next, files.len());
    // Avoid degenerating to one IPC batch per installed file, without
    // freezing the precise boundaries of the bounded requests.
    assert!(installed_batches <= 70_usize.div_ceil(MAX_DESCRIPTOR_BATCH) + 2);
    assert_eq!(
        input_hash_ranges(&[], Some(root)),
        Vec::<std::ops::Range<usize>>::new()
    );
}

type ReferenceGroups = BTreeMap<Ticket, BTreeMap<ContentId, u64>>;

fn reference_groups(
    references: impl IntoIterator<Item = IntermediateReference>,
) -> Result<ReferenceGroups> {
    let mut groups = ReferenceGroups::new();
    for reference in references {
        let blobs = groups.entry(reference.session).or_default();
        ensure!(
            blobs
                .insert(reference.blob.id, reference.blob.size)
                .is_none_or(|old| old == reference.blob.size),
            "conflicting retained content size"
        );
    }
    Ok(groups)
}

#[cfg(test)]
#[test]
fn retained_authorization_groups_exact_content_by_session() -> Result<()> {
    let a = Ticket([1; 32]);
    let b = Ticket([2; 32]);
    let id = ContentId::of(b"retained");
    let reference = |session, size| IntermediateReference {
        session,
        blob: BlobRef { id, size },
    };
    let groups = reference_groups([reference(a, 8), reference(a, 8), reference(b, 8)])?;
    assert_eq!(groups.len(), 2);
    assert_eq!(groups.get(&a), Some(&BTreeMap::from([(id, 8)])));
    assert_eq!(groups.get(&b), Some(&BTreeMap::from([(id, 8)])));
    assert!(reference_groups([reference(a, 8), reference(a, 9)]).is_err());
    Ok(())
}

#[cfg(test)]
#[test]
fn retained_authorization_batches_ipc_and_rechecks_later_requests() -> Result<()> {
    use crate::protocol::{MAX_INTERMEDIATE_AUTHORIZATION_BLOBS, TransferReply, TransferRequest};
    use std::os::unix::net::UnixStream;

    let session = Ticket([1; 32]);
    let other = Ticket([2; 32]);
    let references = (0_u64..513)
        .map(|index| IntermediateReference {
            session,
            blob: BlobRef {
                id: ContentId::of(&index.to_le_bytes()),
                size: index,
            },
        })
        .collect::<Vec<_>>();
    let shared = IntermediateReference {
        session: other,
        blob: references[0].blob,
    };
    let expected = references
        .iter()
        .chain([&shared])
        .map(|reference| (reference.session, reference.blob.id, reference.blob.size))
        .collect::<BTreeSet<_>>();
    let (client, mut server) = UnixStream::pair()?;
    server.set_read_timeout(Some(Duration::from_secs(5)))?;
    let worker = std::thread::spawn(move || -> Result<()> {
        let read_request = |server: &mut UnixStream| -> Result<(Ticket, Vec<BlobRef>)> {
            let Request::Transfer(TransferRequest::IntermediateAuthorize { session, blobs }) =
                crate::ipc::read_sync(server)?
            else {
                anyhow::bail!("unexpected authorization request");
            };
            Ok((session, blobs))
        };
        // Each session must authorize its own exact closure, with bounded
        // messages and no duplicate transfers. Allow different partitioning.
        let mut remaining = expected;
        let mut requests = 0;
        while !remaining.is_empty() {
            let (session, blobs) = read_request(&mut server)?;
            assert!(!blobs.is_empty() && blobs.len() <= MAX_INTERMEDIATE_AUTHORIZATION_BLOBS);
            for blob in blobs {
                assert!(
                    remaining.remove(&(session, blob.id, blob.size)),
                    "duplicate or unexpected authorization"
                );
            }
            requests += 1;
            assert!(requests <= 6, "authorization regressed to excessive IPC");
            crate::util::write_length_prefixed_metadata(
                &mut server,
                Response::Transfer(Ok(TransferReply::Ack)),
            )?;
        }
        // A later operation cannot use an earlier grant after the session
        // has expired or been closed.
        let (actual_session, blobs) = read_request(&mut server)?;
        assert_eq!(actual_session, session);
        assert_eq!(
            blobs,
            [BlobRef {
                id: ContentId::of(&0_u64.to_le_bytes()),
                size: 0
            }]
        );
        crate::util::write_length_prefixed_metadata(
            &mut server,
            Response::Transfer(Err("closed intermediate session".into())),
        )?;
        Ok(())
    });
    let client = NativeCompilerClient::from_namespace(
        Arc::new(tokio::sync::Mutex::new(
            crate::client::ServerConnection::new(Box::new(client))?,
        )),
        crate::protocol::TRANSFER_CHUNK_BYTES,
        NativeNamespacePolicy {
            platform: ContentId::of(b"test"),
            build_timeout_secs: 60,
            renewal_interval_secs: 1,
            max_metadata_bytes: 1 << 20,
            max_result_bytes: 1 << 20,
        },
        &[],
        None,
        crate::config::CompilerAliases::default(),
    );
    client.authorize_references(references.iter().copied().chain([references[0], shared]))?;
    let error = client
        .authorize_references([references[0]])
        .expect_err("closed session must not be reauthorized");
    assert!(error.to_string().contains("closed intermediate session"));
    worker
        .join()
        .map_err(|_| anyhow::anyhow!("authorization fixture panicked"))??;
    Ok(())
}

fn installed_digest_cache(
    catalogs: &[PathBuf],
    provider: Option<DescriptorDigestProvider>,
) -> Arc<SourceDigestCache> {
    Arc::new(
        SourceDigestCache::default()
            .with_descriptor_provider(provider)
            .with_catalogs(catalogs.to_vec()),
    )
}

impl NativeCompilerClient {
    pub fn new(
        config: NativeClientConfig,
        scheduler: Option<HTTPUrl>,
        catalogs: &[PathBuf],
        aliases: crate::config::CompilerAliases,
    ) -> Self {
        let policy = NativeNamespacePolicy {
            platform: ContentId::of(config.platform_contract.as_bytes()),
            build_timeout_secs: config.build_timeout_secs,
            renewal_interval_secs: config.renewal_interval_secs,
            max_metadata_bytes: config.max_metadata_bytes,
            max_result_bytes: config.max_result_bytes,
        };
        Self {
            endpoint: Endpoint::Direct(Box::new(DirectEndpoint {
                config,
                scheduler,
                client: None,
                intermediates: crate::dist::native::result_session::Registry::default(),
                recovery: std::sync::OnceLock::new(),
            })),
            policy,
            toolchain_digests: installed_digest_cache(catalogs, None),
            aliases,
            provenance_directory: None,
            preparation: None,
            native_descriptors: None,
            #[cfg(all(
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            compiler_probes: Arc::default(),
        }
    }

    #[cfg(feature = "dist-server")]
    pub(crate) fn with_node(
        mut self,
        peer: Arc<sccache_cluster_identity::PeerCredentials>,
        content: crate::dist::native::LocalContent,
    ) -> Result<Self> {
        let Endpoint::Direct(endpoint) = &mut self.endpoint else {
            anyhow::bail!("node compiler requires direct service");
        };
        let client = NativeCacheClient::new(
            &endpoint.config.endpoint.to_url(),
            crate::dist::cluster::PeerTransport::new(peer),
            Duration::from_secs(endpoint.config.request_timeout_secs),
            endpoint.config.max_metadata_bytes,
        )?
        .with_local_content(content)?;
        endpoint.client = Some(client);
        Ok(self)
    }

    pub fn from_namespace(
        connection: SharedConnection,
        chunk_bytes: usize,
        policy: NativeNamespacePolicy,
        catalogs: &[PathBuf],
        provider: Option<DescriptorDigestProvider>,
        aliases: crate::config::CompilerAliases,
    ) -> Self {
        Self {
            endpoint: Endpoint::Namespace {
                connection,
                chunk_bytes,
            },
            policy,
            toolchain_digests: installed_digest_cache(catalogs, provider),
            aliases,
            provenance_directory: None,
            preparation: None,
            native_descriptors: None,
            #[cfg(all(
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            compiler_probes: Arc::default(),
        }
    }

    #[must_use = "the returned client owns the preparation budget"]
    pub(crate) fn with_preparation_budget(
        mut self,
        budget: Option<crate::jobserver::remote::RemoteClient>,
    ) -> Self {
        self.preparation = budget;
        self
    }

    #[must_use = "the returned client owns the private result descriptor channel"]
    pub(crate) fn with_native_descriptors(
        mut self,
        descriptors: Option<Arc<crate::dist::native::broker::NativeDescriptors>>,
    ) -> Self {
        self.native_descriptors = descriptors;
        self
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[must_use = "the returned client owns the shared probe memo"]
    pub(crate) fn with_compiler_probes(
        mut self,
        probes: Arc<super::probe_memo::ProbeMemo>,
    ) -> Self {
        self.compiler_probes = probes;
        self
    }

    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn compiler_probes(&self) -> Arc<super::probe_memo::ProbeMemo> {
        Arc::clone(&self.compiler_probes)
    }

    pub(super) async fn acquire_preparation(
        self: &Arc<Self>,
    ) -> Result<super::preparation::Admission> {
        let permit = if let Some(budget) = &self.preparation {
            crate::server::activity::phase(crate::server::activity::Phase::PreparationAdmission);
            Some(budget.acquire().await?)
        } else {
            None
        };
        let admission = super::preparation::Admission::new(permit, &self.policy);
        #[cfg(all(
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let admission = admission.with_client(self);
        Ok(admission)
    }

    #[must_use = "the returned native compiler client carries the observation configuration"]
    pub(crate) fn with_provenance_directory(mut self, directory: Option<PathBuf>) -> Self {
        self.provenance_directory = directory;
        self
    }

    /// Authorize the complete set of observed retained identities before
    /// publishing a fingerprint or input tree. Group by the original build
    /// session: possession of the same content in another session does not
    /// authorize this descriptor. No authorization is cached across calls.
    fn authorize_references(
        &self,
        references: impl IntoIterator<Item = IntermediateReference>,
    ) -> Result<()> {
        self.authorize_references_with_connection(references, false)
    }

    fn authorize_references_with_connection(
        &self,
        references: impl IntoIterator<Item = IntermediateReference>,
        live_link: bool,
    ) -> Result<()> {
        use crate::protocol::{
            MAX_INTERMEDIATE_AUTHORIZATION_BLOBS, TransferReply, TransferRequest,
        };
        let groups = reference_groups(references)?;
        if groups.is_empty() {
            return Ok(());
        }
        let _interval = TraceInterval::new(IntervalKind::RetainedAuthorization);
        for (session, blobs) in groups {
            let blobs = blobs
                .into_iter()
                .map(|(id, size)| BlobRef { id, size })
                .collect::<Vec<_>>();
            match &self.endpoint {
                Endpoint::Direct(endpoint) => {
                    // SAFETY: geteuid only queries process credentials.
                    let group = endpoint
                        .intermediates
                        .get(unsafe { libc::geteuid() }, session)?;
                    for batch in blobs.chunks(MAX_INTERMEDIATE_AUTHORIZATION_BLOBS) {
                        group.authorize(batch)?;
                    }
                }
                Endpoint::Namespace { .. } if live_link => {
                    // The active action exchange owns the shared connection.
                    // Authenticate retained inputs on an independent connection,
                    // just as retained-content fetching already does.
                    crate::dist::native::intermediate::authorize_blobs(session, &blobs)?;
                }
                Endpoint::Namespace { connection, .. } => {
                    let mut connection = connection.blocking_lock();
                    for batch in blobs.chunks(MAX_INTERMEDIATE_AUTHORIZATION_BLOBS) {
                        ensure!(
                            matches!(
                                connection.transfer(TransferRequest::IntermediateAuthorize {
                                    session,
                                    blobs: batch.to_vec(),
                                })?,
                                TransferReply::Ack
                            ),
                            "unexpected intermediate authorization response"
                        );
                    }
                    drop(connection);
                }
            }
        }
        Ok(())
    }

    fn reference_provider(
        &self,
        reference: IntermediateReference,
    ) -> Result<ReferenceBlobProvider> {
        match &self.endpoint {
            Endpoint::Direct(endpoint) => {
                // SAFETY: geteuid only queries process credentials.
                let group = endpoint
                    .intermediates
                    .get(unsafe { libc::geteuid() }, reference.session)?;
                Ok(ReferenceBlobProvider::retained(
                    reference.session,
                    move |blob| {
                        ensure!(
                            blob == reference.blob,
                            "different requested retained content"
                        );
                        Ok(Box::new(group.read(blob)?))
                    },
                ))
            }
            Endpoint::Namespace { .. } => Ok(crate::dist::native::intermediate::source(reference)),
        }
    }

    fn project_archive_batch(
        &self,
        session: Ticket,
        originals: &[BlobRef],
    ) -> Result<Vec<crate::build_runtime::OwnerProjection>> {
        let _interval = TraceInterval::new(IntervalKind::RetainedArchiveProjection);
        match &self.endpoint {
            Endpoint::Direct(endpoint) => {
                // SAFETY: geteuid only queries process credentials.
                let group = endpoint
                    .intermediates
                    .get(unsafe { libc::geteuid() }, session)?;
                group.project_archives(originals)
            }
            Endpoint::Namespace { .. } => {
                crate::dist::native::intermediate::project_archives(session, originals.to_vec())
            }
        }
    }

    /// The mapping reads reference attributes from pinned descriptors, but
    /// does not read their data. Authenticate every observed identity before
    /// returning the finished tree to any cache or execution caller.
    fn prepare_mapping(
        &self,
        mapping: MappedTree,
        observed: &InvocationDigests,
        live_link: bool,
        cache: Option<&SourceDigestCache>,
    ) -> Result<PreparedTree> {
        let references = RefCell::new(Vec::new());
        let capture = TraceInterval::new(IntervalKind::MappedInputCapture);
        let resolve = |file: &crate::build_runtime::PinnedInput, _: &Path| {
            let Some(reference) = intermediate_reference(file)? else {
                return Ok(None);
            };
            let provider = self.reference_provider(reference)?;
            references.borrow_mut().push(reference);
            Ok(Some((reference.blob, provider)))
        };
        let tree = match cache {
            Some(cache) => {
                mapping.prepare_with_cache_and_references(cache, &resolve, Some(observed))
            }
            None => mapping.prepare_with_references(&resolve, Some(observed)),
        }?;
        drop(capture);
        self.authorize_references_with_connection(references.into_inner(), live_link)?;
        Ok(tree)
    }
}

impl NativePreparation {
    pub(crate) async fn hash_files(
        &self,
        files: &[PathBuf],
        pool: &tokio::runtime::Handle,
    ) -> Result<Vec<ContentId>> {
        self.hash_inputs(files, None, pool).await
    }

    /// Reuse installed toolchain content digests for files selected by
    /// compiler dependency discovery. Mutable project inputs still use
    /// descriptor content hashes or retained CAS references.
    pub(crate) async fn hash_compiler_inputs(
        &self,
        files: &[PathBuf],
        sysroot: &Path,
        pool: &tokio::runtime::Handle,
    ) -> Result<Vec<ContentId>> {
        self.hash_inputs(files, Some(sysroot.canonicalize()?), pool)
            .await
    }

    fn hash_input_chunk(
        &self,
        files: &[PathBuf],
        sysroot: Option<&Path>,
    ) -> Result<Vec<InputIdentity>> {
        if files
            .first()
            .is_some_and(|path| sysroot.is_some_and(|root| path.starts_with(root)))
        {
            let mut digests = Vec::with_capacity(files.len());
            let mut toolchain = Vec::new();
            let mut positions = Vec::new();
            for path in files {
                if path.is_dir() {
                    digests.push(Some(InputIdentity::Digest(
                        crate::util::CompilerKeyHasher::path_sync(path)?,
                    )));
                } else {
                    positions.push(digests.len());
                    toolchain.push(path.clone());
                    digests.push(None);
                }
            }
            for (position, (blob, reference)) in positions
                .into_iter()
                .zip(self.installed_file_identities(&toolchain)?)
            {
                digests[position] =
                    Some(reference.map_or(InputIdentity::Digest(blob.id), InputIdentity::Retained));
            }
            return digests
                .into_iter()
                .map(|digest| digest.context("missing input digest"))
                .collect();
        }
        let environment = self.managed_environment()?;
        files
            .iter()
            .map(|path| {
                if let Some(environment) = &environment
                    && let Some(blob) = environment.file(path)?
                {
                    return Ok(InputIdentity::Digest(blob.id));
                }
                if path.is_dir() {
                    return Ok(InputIdentity::Digest(
                        crate::util::CompilerKeyHasher::path_sync(path)?,
                    ));
                }
                let file = crate::build_runtime::PinnedInput::open(path, true)?;
                if let Some(reference) = intermediate_reference(&file)? {
                    return Ok(InputIdentity::Retained(reference));
                }
                // Mature observations are reused only inside this request.
                // Recent files are re-read; no cross-invocation source memo.
                let blob = self.observed.digest_input(&file)?;
                Ok(InputIdentity::Digest(blob.id))
            })
            .collect()
    }

    async fn hash_inputs(
        &self,
        files: &[PathBuf],
        sysroot: Option<PathBuf>,
        pool: &tokio::runtime::Handle,
    ) -> Result<Vec<ContentId>> {
        let client = self.clone();
        let hashing = TraceInterval::new(IntervalKind::InputHashBatch);
        let ranges = input_hash_ranges(files, sysroot.as_deref());
        let files = files.to_vec();
        let identities = crate::util::hash_input_batch(&ranges, pool, move |range| {
            client.hash_input_chunk(&files[range.clone()], sysroot.as_deref())
        })
        .await?;
        let identities = identities.into_iter().flatten();
        drop(hashing);
        let mut references = Vec::new();
        let digests = identities
            .into_iter()
            .map(|identity| match identity {
                InputIdentity::Digest(digest) => digest,
                InputIdentity::Retained(reference) => {
                    references.push(reference);
                    reference.blob.id
                }
            })
            .collect();
        if !references.is_empty() {
            let client = Arc::clone(&self.client);
            super::preparation::blocking(pool, move || client.authorize_references(references))
                .await??;
        }
        Ok(digests)
    }
}

impl NativeCompilerClient {
    pub fn toolchain_digests(&self) -> Arc<SourceDigestCache> {
        Arc::clone(&self.toolchain_digests)
    }

    pub const fn namespace_policy(&self) -> &NativeNamespacePolicy {
        &self.policy
    }

    pub fn serve_namespace(&self, stream: broker::DaemonStream, uid: u32) -> Result<()> {
        let client = self.connect_http()?;
        let Endpoint::Direct(endpoint) = &self.endpoint else {
            anyhow::bail!("native namespace endpoint cannot serve");
        };
        broker::serve_action(&client, &self.policy, stream, &endpoint.intermediates, uid)
    }

    pub(crate) fn open_intermediate(
        &self,
        uid: u32,
    ) -> Result<(
        crate::build_runtime::wire::Ticket,
        Arc<crate::dist::native::result_session::NativeResultSession>,
    )> {
        let Endpoint::Direct(endpoint) = &self.endpoint else {
            anyhow::bail!("intermediate registry is daemon-owned");
        };
        let session = Arc::new(
            crate::dist::native::result_session::NativeResultSession::open(
                self.connect_http()?,
                Duration::from_secs(self.policy.renewal_interval_secs),
            )?,
        );
        let token = endpoint.intermediates.insert(uid, &session)?;
        Ok((token, session))
    }

    pub(crate) fn intermediate(
        &self,
        uid: u32,
        token: crate::build_runtime::wire::Ticket,
    ) -> Result<Arc<crate::dist::native::result_session::NativeResultSession>> {
        let Endpoint::Direct(endpoint) = &self.endpoint else {
            anyhow::bail!("intermediate registry is daemon-owned");
        };
        endpoint.intermediates.get(uid, token)
    }

    pub async fn status(self: &Arc<Self>) -> DistInfo {
        match &self.endpoint {
            Endpoint::Namespace { connection, .. } => {
                let result = connection_task(Arc::clone(connection), |conn| {
                    let Response::DistStatus(status) = conn.request(Request::DistStatus)? else {
                        anyhow::bail!("unexpected native namespace distribution status");
                    };
                    Ok(status)
                })
                .await;
                result.unwrap_or_else(|error| {
                    DistInfo::NotConnected(None, format!("native daemon unavailable: {error:#}"))
                })
            }
            Endpoint::Direct(endpoint) => {
                let scheduler = &endpoint.scheduler;
                let client = Arc::clone(self);
                let result = async {
                    // Credential refresh uses the synchronous
                    // cluster runtime bridge; do not block the async IPC task.
                    let transport =
                        tokio::task::spawn_blocking(move || client.connect_http()).await??;
                    transport.scheduler_status().await
                }
                .await;
                match result {
                    Ok(status) => DistInfo::SchedulerStatus(scheduler.clone(), status),
                    Err(error) => DistInfo::NotConnected(
                        scheduler.clone(),
                        format!("native scheduler unavailable: {error:#}"),
                    ),
                }
            }
        }
    }

    pub(crate) async fn report_live_traces(
        self: &Arc<Self>,
        report: &crate::build_runtime::wire::LiveTraceBatch,
    ) -> Result<()> {
        let client = Arc::clone(self);
        let transport = tokio::task::spawn_blocking(move || client.connect_http()).await??;
        transport.report_live_traces(report).await
    }

    pub(crate) fn prepare_recovery(&self) -> Result<()> {
        let Endpoint::Direct(endpoint) = &self.endpoint else {
            return Ok(());
        };
        if let Some(path) = &endpoint.config.scheduler_recovery_state {
            let recovery = Arc::new(crate::dist::native::recovery::Recovery::new(path.clone())?);
            anyhow::ensure!(
                endpoint.recovery.set(recovery).is_ok(),
                "scheduler recovery already initialized"
            );
        }
        Ok(())
    }

    pub(crate) async fn watch_scheduler(self: Arc<Self>) {
        let Endpoint::Direct(endpoint) = &self.endpoint else {
            return;
        };
        let Some(recovery) = endpoint.recovery.get().cloned() else {
            return;
        };
        loop {
            let client = Arc::clone(&self);
            match tokio::task::spawn_blocking(move || client.connect_http()).await {
                Ok(Ok(client)) => {
                    recovery.watch(&client).await;
                    return;
                }
                Ok(Err(error)) => debug!("Initial scheduler recovery connection: {error:#}"),
                Err(error) => warn!("Scheduler recovery connection task: {error:#}"),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    pub(crate) fn connect_http(&self) -> Result<NativeCacheClient> {
        let Endpoint::Direct(endpoint) = &self.endpoint else {
            anyhow::bail!("namespace client cannot authenticate directly with scheduler");
        };
        let client = endpoint
            .client
            .clone()
            .context("native submission requires a managed node")?;
        client.refresh_credentials();
        Ok(client.with_recovery(endpoint.recovery.get().cloned()))
    }

    async fn stage_lease(self: &Arc<Self>, pool: &tokio::runtime::Handle) -> Result<StageLease> {
        use crate::build_runtime::ReferenceBlobProvider;
        let client = Arc::clone(self);
        pool.spawn_blocking(move || {
            match &client.endpoint {
                Endpoint::Direct(_) => {
                    // SAFETY: geteuid only queries process credentials.
                    let (token, group) = client.open_intermediate(unsafe { libc::geteuid() })?;
                    let provider = ReferenceBlobProvider::retained(token, move |blob| {
                        Ok(Box::new(group.read(blob)?))
                    });
                    Ok(StageLease { token, provider })
                }
                Endpoint::Namespace { .. } => {
                    use crate::build_runtime::intermediate_fs::IntermediateReference;
                    use crate::dist::native::intermediate;
                    let (token, connection) = intermediate::open()?;
                    // Keep the daemon-owned retention group alive for every
                    // reference handed to a dependent action.
                    let lease = std::sync::Mutex::new(connection);
                    let provider = ReferenceBlobProvider::retained(token, move |blob| {
                        let _lease = lease
                            .lock()
                            .map_err(|_| anyhow::anyhow!("stage lease poisoned"))?;
                        intermediate::source(IntermediateReference {
                            session: token,
                            blob,
                        })
                        .open(blob)
                    });
                    Ok(StageLease { token, provider })
                }
            }
        })
        .await?
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one origin continuation owns the complete dependency transaction and attempt state"
    )]
    fn dependency_resolver(
        self: &Arc<Self>,
        plan: &CompilerPlan,
        observed: Arc<InvocationDigests>,
        resolved: &Arc<std::sync::Mutex<Option<CompilerPlan>>>,
    ) -> Option<crate::dist::native::OriginDependencyResolver> {
        plan.spec.discovers_dependencies().then(|| {
            let mut initial = plan.clone();
            initial.runtime_closure_audit = runtime_dependencies::ClosureAudit::for_request(
                initial.spec.runtime_dependencies,
            );
            let mut current = initial.clone();
            let mut attempt_root = initial.spec.root.id;
            let mut attempt_outputs = initial.live_companions.clone();
            let mut pending_link = None;
            let mut verified_replay: Option<VerifiedReplay> = None;
            let mut native = NativePreparation::new(Arc::clone(self));
            native.live_link = true;
            native.observed = observed;
            let resolved = Arc::clone(resolved);
            Box::new(
                move |demand: &crate::build_runtime::wire::DependencyDemand| {
                    use crate::build_runtime::wire::{
                        DependencyDecision, DependencyRequest, DependencyResolution,
                    };
                    let replay_seed = if demand.sequence == 0 {
                        let seed = match &demand.request {
                            DependencyRequest::Replay(_) | DependencyRequest::ReplayWorking(_) => None,
                            DependencyRequest::Preflight(_) => verified_replay.take(),
                            _ => {
                                verified_replay = None;
                                None
                            }
                        };
                        current = initial.clone();
                        attempt_root = current.spec.root.id;
                        attempt_outputs.clone_from(&current.live_companions);
                        pending_link = None;
                        *resolved
                            .lock()
                            .map_err(|_| anyhow::anyhow!("resolved dependency plan poisoned"))? =
                            None;
                        seed
                    } else {
                        None
                    };
                    let count = current.inputs.len();
                    let decision = match &demand.request {
                        DependencyRequest::Preflight(proof) => {
                            let (receipt, snapshot) = match replay_seed.as_ref() {
                                Some(VerifiedReplay::Runtime { receipt, snapshot }) => (Some(receipt.as_ref()), snapshot.as_deref()),
                                Some(VerifiedReplay::Working(snapshot)) => {
                                    snapshot.seed_cold(&mut current);
                                    (None, None)
                                }
                                None => (None, None),
                            };
                            let decision = current.preflight_runtime(Some(&native), proof.as_deref(), receipt, snapshot)?;
                            attempt_root = current.spec.root.id;
                            attempt_outputs.clone_from(&current.live_companions);
                            current.seen_live_companions.clear();
                            decision
                        }

                        DependencyRequest::Link(request) => {
                            ensure!(pending_link.is_none(), "previous linker snapshot still outstanding");
                            let scope = Arc::new(link_capture::LinkProbeScope::new(&current)?);
                            current.resolve_live_link_round(&native, (**request).clone(), scope, &mut pending_link)?
                        }
                        DependencyRequest::LinkResponse(response) => {
                            let (mut request, expected, scope) = pending_link.take().context("unexpected linker response snapshot")?;
                            ensure!(response.answers(&expected), "linker response does not match pending probes");
                            request.append_response((**response).clone())?;
                            current.resolve_live_link_round(&native, request, scope, &mut pending_link)?
                        }
                        DependencyRequest::EarlyArtifact(prefix) => {
                            if current.live_companions == attempt_outputs {
                                runtime_dependencies::resolve_early(&mut current, attempt_root, &prefix.receipt)
                            } else {
                                DependencyDecision::EarlyArtifact { approved: false }
                            }
                        }
                        DependencyRequest::Runtime(receipt) => {
                            let decision = current.resolve_runtime_attempt(
                                &native, receipt, attempt_root, &attempt_outputs,
                            )?;
                            current.runtime_link_required.clear();
                            current.runtime_link_contexts.clear();
                            attempt_root = current.spec.root.id;
                            attempt_outputs.clone_from(&current.live_companions);
                            current.seen_live_companions.clear();
                            decision
                        }
                        DependencyRequest::ReplayWorking(replay) => {
                            match current.replay_working_runtime_captured(&native, replay, verified_replay.is_none()) {
                                Ok((decision, snapshot)) => {
                                    if matches!(decision, DependencyDecision::Verified { .. }) && verified_replay.is_none() {
                                        verified_replay = snapshot.map(|snapshot| VerifiedReplay::Working(Box::new(snapshot)));
                                    }
                                    decision
                                }
                                Err(error) => {
                                    debug!("working producer receipt no longer matches caller: {error:#}");
                                    DependencyDecision::Retry
                                }
                            }
                        }
                        DependencyRequest::Replay(replay) => {
                            match current.replay_runtime_captured(Some(&native), replay, None, verified_replay.is_none()) {
                                Ok((decision, snapshot)) => {
                                    if matches!(decision, DependencyDecision::Verified { .. }) && verified_replay.is_none() {
                                        // Keep the newest eligible replay and its current
                                        // prepared closure, not just historical coordinates.
                                        verified_replay = Some(VerifiedReplay::Runtime { receipt: replay.clone(), snapshot: snapshot.map(Box::new) });
                                    }
                                    decision
                                }
                                Err(error) => {
                                    debug!("approved runtime receipt no longer matches caller: {error:#}");
                                    DependencyDecision::Retry
                                }
                            }
                        }
                    };
                    let evidence = match decision {
                        DependencyDecision::Verified { evidence, .. } => Some(Some(evidence)),
                        DependencyDecision::Link(_)
                            if !current.spec.runtime_dependencies.observes() =>
                        {
                            Some(None)
                        }
                        _ => None,
                    };
                    if let Some(evidence) = evidence {
                        let mut completed = current.clone();
                        completed.spec.resolve_dependencies(evidence)?;
                        *resolved
                            .lock()
                            .map_err(|_| anyhow::anyhow!("resolved dependency plan poisoned"))? =
                            Some(completed);
                    }
                    Ok((
                        DependencyResolution {
                            root: current.spec.root.clone(),
                            outputs: current.live_companions.clone(),
                            decision,
                        },
                        current.inputs[count..].to_vec(),
                        current.live_companions.keys().map(|name| {
                            (name.clone(), current.destinations[name].clone())
                        }).collect(),
                    ))
                },
            ) as crate::dist::native::OriginDependencyResolver
        })
    }

    /// Dispatch an already declared action through the ordinary global result
    /// cache, without compiler discovery or a second result-store protocol.
    async fn execute_action(
        self: Arc<Self>,
        submission: broker::ActionSubmission,
        pool: &tokio::runtime::Handle,
    ) -> Result<NativeBuildResult> {
        match &self.endpoint {
            Endpoint::Direct(_) => {
                let action = crate::dist::native::action::ActionControl::new(Duration::from_secs(
                    self.policy.build_timeout_secs,
                ))?;
                let mut task = crate::dist::native::action::ActionTask::spawn(
                    pool,
                    action.clone(),
                    crate::server::activity::inherit_blocking(move || {
                        let Endpoint::Direct(endpoint) = &self.endpoint else {
                            unreachable!()
                        };
                        let mut policy = self.policy.build_policy(submission.mode);
                        policy.delivery_umask = crate::util::current_umask();
                        policy.relocate_split_dwarf = submission.relocate_split_dwarf;
                        policy.gcov_delivery = submission.gcov_delivery;
                        self.connect_http()?.for_action(action).run_action_retained(
                            &submission.spec,
                            &submission.inputs,
                            &submission.destinations,
                            &policy,
                            (
                                &endpoint.intermediates,
                                // SAFETY: geteuid only queries process credentials.
                                unsafe { libc::geteuid() },
                            ),
                            (submission.retained, submission.dependency_resolver),
                        )
                    }),
                );
                task.join().await
            }
            Endpoint::Namespace {
                connection,
                chunk_bytes,
            } => {
                broker::run_action(
                    Arc::clone(connection),
                    *chunk_bytes,
                    self.policy.clone(),
                    submission,
                )
                .await
            }
        }
        .context(crate::errors::DistributedActionError)
    }

    async fn execute(
        self: Arc<Self>,
        plan: CompilerPlan,
        observed: Arc<InvocationDigests>,
        mode: ActionMode,
        retained: BTreeSet<crate::build_runtime::wire::Ticket>,
        pool: &tokio::runtime::Handle,
    ) -> Result<(NativeBuildResult, crate::build_runtime::ActionKey)> {
        let frontend = self.provenance_directory.as_ref().map(|_| {
            if plan.spec.rust_argument_offset.is_some() {
                crate::compiler::rust::provenance_roles(&plan.spec)
            } else {
                crate::build_runtime::provenance::FrontendEvidence::default()
            }
        });
        let resolved = Arc::new(std::sync::Mutex::new(None));
        let dependency_resolver = self.dependency_resolver(&plan, observed, &resolved);
        let key = record_native_command(&plan)?;
        let provenance_directory = self.provenance_directory.clone();
        let provenance_limit = self.policy.max_metadata_bytes;
        let provenance_plan = provenance_directory.as_ref().map(|_| plan.clone());
        let split_link = !plan.spec.working_inputs.is_empty();
        let initial_companions = if split_link {
            NativeLink::stage_companions(&plan)
        } else {
            Vec::new()
        };
        let result = Arc::clone(&self)
            .execute_action(
                broker::ActionSubmission {
                    dependency_resolver,
                    spec: plan.spec,
                    mode,
                    inputs: plan.inputs,
                    destinations: plan.destinations,
                    retained,
                    native_descriptors: self.native_descriptors.clone(),
                    relocate_split_dwarf: plan.relocate_split_dwarf,
                    gcov_delivery: plan.gcov_delivery,
                },
                pool,
            )
            .await?;
        let resolved = resolved
            .lock()
            .map_err(|_| anyhow::anyhow!("resolved link plan poisoned"))?
            .take();
        let key = verified_action_key(key, resolved.as_ref())?;
        if split_link && result.output.status.success() {
            // Live discovery can add or withdraw companions. Rejoin only
            // those in the final approved delivery contract, including hits.
            let staged = resolved
                .as_ref()
                .map_or(initial_companions, NativeLink::stage_companions);
            pool.spawn_blocking(move || NativeLink::join_companions(staged))
                .await??;
        }
        let result = record_completed_provenance(
            result,
            provenance_directory,
            resolved.or(provenance_plan),
            provenance_limit,
            frontend,
            pool,
        )
        .await?;
        Ok((result, key))
    }
}

fn verified_action_key(
    key: crate::build_runtime::ActionKey,
    resolved: Option<&CompilerPlan>,
) -> Result<crate::build_runtime::ActionKey> {
    resolved.map_or(Ok(key), |plan| {
        let request = plan.spec.action_request()?;
        let fingerprint = request.action_fingerprint()?;
        let verified_key = fingerprint.key()?;
        if verified_key != key {
            crate::server::activity::observe_action_fingerprint(&fingerprint, verified_key);
        }
        record_native_argument_evidence(plan, verified_key);
        plan.runtime_closure_audit.emit(&request, plan.spec.runtime_dependencies, verified_key);
        let key = verified_key;
        debug!(
            "Verified native action {key:?}: result={:?}; command={:?}; scratch={:?}; outputs={:?}; root={:?}",
            fingerprint.components, plan.spec.command.input_components()?,
            plan.spec.scratch, plan.spec.outputs, plan.spec.root.id
        );
        Ok::<_, anyhow::Error>(key)
    })
}

fn record_native_command(plan: &CompilerPlan) -> Result<crate::build_runtime::ActionKey> {
    let (fingerprint, key) = crate::server::activity::record_action_fingerprint(&plan.spec)?;
    debug!(
        "native action {key:?}: components={:?}; input trees={:?}",
        fingerprint.components,
        plan.inputs.iter().map(PreparedTree::id).collect::<Vec<_>>()
    );
    record_native_argument_evidence(plan, key);
    let command = &plan.spec.command;
    trace!(target: "native_command_arguments", "Native action {key:?}: cwd={:?} argv={:?}", command.cwd, command.arguments.iter().map(|arg| String::from_utf8_lossy(arg)).collect::<Vec<_>>());
    Ok(key)
}

fn record_native_argument_evidence(plan: &CompilerPlan, key: crate::build_runtime::ActionKey) {
    use crate::server::activity::{self, NATIVE_ARGUMENT_EVIDENCE_KIND};
    if activity::trace_context().is_some() {
        match super::input_evidence::native_argument_fields(
            &plan.spec.command,
            plan.gnu_driver_arguments,
        ) {
            Ok(fields) => {
                super::input_evidence::emit(
                    NATIVE_ARGUMENT_EVIDENCE_KIND,
                    ContentId(key.0),
                    fields,
                );
            }
            Err(error) => debug!("Could not audit native arguments: {error:#}"),
        }
    }
}

async fn record_completed_provenance(
    result: NativeBuildResult,
    directory: Option<PathBuf>,
    plan: Option<CompilerPlan>,
    limit: u64,
    frontend: Option<crate::build_runtime::provenance::FrontendEvidence>,
    pool: &tokio::runtime::Handle,
) -> Result<NativeBuildResult> {
    if let Some(directory) = directory
        && result.output.status.success()
    {
        let plan = plan.context("missing provenance plan")?;
        let provenance = provenance_capture::Capture::new(
            &directory,
            &plan,
            limit,
            frontend.unwrap_or_default(),
        );
        pool.spawn_blocking(move || provenance.record(result))
            .await?
    } else {
        Ok(result)
    }
}

struct StageLease {
    token: crate::build_runtime::wire::Ticket,
    provider: crate::build_runtime::ReferenceBlobProvider,
}

struct NativeOutput {
    name: String,
    source: PathBuf,
    destination: PathBuf,
    remote: Option<BuildPath>,
    private_directory: Option<BuildPath>,
    required: bool,
    kind: OutputKind,
}

impl NativeOutput {
    fn file(cwd: &Path, output: FileObjectSource) -> Self {
        let path = cwd.join(output.path);
        Self {
            name: output.key,
            source: path.clone(),
            destination: path,
            remote: None,
            private_directory: None,
            required: !output.optional,
            kind: OutputKind::File,
        }
    }
    const fn generated(name: String, source: PathBuf, destination: PathBuf) -> Self {
        Self {
            name,
            source,
            destination,
            remote: None,
            private_directory: None,
            required: true,
            kind: OutputKind::GeneratedTree,
        }
    }

    fn in_private_directory(mut self, directory: &str) -> Result<Self> {
        let name = self.source.file_name().context("missing output filename")?;
        let path = Path::new(directory).join(name);
        self.remote = Some(BuildPath::new(path.as_os_str().as_bytes().to_vec())?);
        self.private_directory = Some(BuildPath::new(directory.as_bytes().to_vec())?);
        Ok(self)
    }

    fn is_stream(&self) -> bool {
        matches!(self.source.to_str(), Some("/dev/null" | "/dev/stdout"))
    }

    fn remote_path(&self, layout: &mut pkg::CompilerInputs, cwd: &Path) -> Result<BuildPath> {
        // Canonical relocatable artifacts are ordinary files on the worker;
        // the caller may select discard or stdout delivery instead.
        if self.is_stream() {
            return self
                .remote
                .clone()
                .context("stream output requires a canonical artifact");
        }
        let path = if self.kind.is_tree() {
            PathBuf::from(layout.directory(&self.source)?)
        } else {
            match std::fs::symlink_metadata(&self.source) {
                Ok(metadata) => ensure!(
                    metadata.is_file(),
                    "native output would replace a nonregular file"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("inspect native output destination"),
            }
            if let Some(remote) = &self.remote {
                return Ok(remote.clone());
            }
            let parent = self
                .source
                .parent()
                .context("native output parent missing")?;
            let name = self
                .source
                .file_name()
                .context("native output name missing")?;
            let parent = if self.kind == OutputKind::FileWithParents {
                layout.generated_output_parent(parent, cwd)?
            } else {
                layout.directory(parent)?
            };
            Path::new(&parent).join(name)
        };
        BuildPath::new(path.as_os_str().as_bytes().to_vec())
    }
}

/// A canonical regular artifact delivered as bytes on the caller's stdout.
/// The private delivery path is not a worker input or a cache-key component.
struct StdoutArtifact(tempfile::TempDir);

impl StdoutArtifact {
    fn prepare(outputs: &mut [NativeOutput]) -> Result<Option<Self>> {
        let mut streams = outputs
            .iter_mut()
            .filter(|output| output.source == Path::new("/dev/stdout"));
        let Some(output) = streams.next() else {
            return Ok(None);
        };
        ensure!(
            streams.next().is_none(),
            "multiple canonical stdout outputs"
        );
        let directory = tempfile::Builder::new()
            .prefix("sccache-native-stdout-")
            .tempdir()?;
        output.destination = directory.path().join("object");
        Ok(Some(Self(directory)))
    }

    async fn deliver(
        self,
        output: &mut process::Output,
        pool: &tokio::runtime::Handle,
    ) -> Result<()> {
        if output.status.success() {
            let bytes = pool
                .spawn_blocking(move || std::fs::read(self.0.path().join("object")))
                .await??;
            output.stdout.extend(bytes);
        }
        Ok(())
    }
}

/// Select packaging requirements for extensions executing native code.
fn opaque_compiler_extension(command: &CommandSpec, inputs: &TreeManifest) -> bool {
    command.arguments.iter().any(|arg| {
        [
            b"-fplugin".as_slice(),
            b"-fpass-plugin",
            b"-load",
            b"-add-plugin",
            b"-plugin",
            b"-wrapper",
            b"-specs",
            b"--specs",
            b"-Zcodegen-backend",
            b"codegen-backend=",
        ]
        .iter()
        .any(|prefix| arg.starts_with(prefix))
    }) || inputs
        .entries
        .keys()
        .any(|path| path.as_bytes().ends_with(b".so"))
}

struct PreparedToolchain {
    environment: Option<Arc<crate::server::shared::installations::PreparedEnvironment>>,
    tree: PreparedTree,
    installed: Vec<PreparedTree>,
    runtime_bootstrap: BTreeSet<PathBuf>,
    additional_identity: Option<ContentId>,
    coordinates: dist::PathLayout,
}

fn normalize_toolchain_environment(
    command: &mut CommandSpec,
    preserves_environment: bool,
    preprocessed_c: bool,
) {
    if !preserves_environment {
        // The preprocessor already consumed source-level environment.
        // Construct the remaining driver environment explicitly. Search
        // paths are established by the actual toolchain package above.
        command.environment.retain(|name, _| {
            let name = name.as_slice();
            [
                b"PATH".as_slice(),
                b"LD_LIBRARY_PATH",
                b"CCC_OVERRIDE_OPTIONS",
            ]
            .contains(&name)
                || super::c_driver_environment::darwin_variable(std::ffi::OsStr::from_bytes(name))
                || (!preprocessed_c
                    && [
                        b"SOURCE_DATE_EPOCH".as_slice(),
                        b"GCC_EXEC_PREFIX",
                        b"COMPILER_PATH",
                        b"LIBRARY_PATH",
                        b"CUDA_PATH",
                        b"CUDA_HOME",
                        b"NVCC_PREPEND_FLAGS",
                        b"NVCC_APPEND_FLAGS",
                    ]
                    .contains(&name))
        });
        for (name, value) in [
            (b"LANG".as_slice(), b"C".as_slice()),
            (b"LC_ALL", b"C"),
            (b"TZ", b"UTC"),
        ] {
            command.environment.insert(name.to_vec(), value.to_vec());
        }
    }
}

fn prepare_managed_toolchain(
    packager: &super::packaging::DeferredToolchain,
    native: &NativePreparation,
    command: &mut CommandSpec,
    opaque: bool,
    preserves_environment: bool,
) -> Result<Option<PreparedToolchain>> {
    if let Some(environment) = native.managed_environment()?
        && let Some(executable) = packager.managed_executable()
        && environment.compiler(executable)?.is_some()
        && packager.managed_covers_inputs(&environment)?
    {
        let layout = environment.layout()?;
        let path = Path::new(std::ffi::OsStr::from_bytes(command.executable.as_bytes()));
        ensure!(
            environment.file(path)?.is_some(),
            "managed compiler command escaped the selected environment"
        );
        normalize_toolchain_environment(
            command,
            preserves_environment,
            packager.preprocessed_c(opaque),
        );
        return Ok(Some(PreparedToolchain {
            tree: layout.residual().clone(),
            environment: Some(layout),
            installed: Vec::new(),
            runtime_bootstrap: BTreeSet::new(),
            additional_identity: Some(ContentId(environment.id().0)),
            coordinates: dist::PathLayout::default(),
        }));
    }
    Ok(None)
}

fn prepare_toolchain(
    packager: super::packaging::DeferredToolchain,
    digests: &SourceDigestCache,
    native: Option<&NativePreparation>,
    command: &mut CommandSpec,
    inputs: &TreeManifest,
) -> Result<PreparedToolchain> {
    let _capture = TraceInterval::new(IntervalKind::ToolchainCapture);
    let opaque = packager.uses_opaque_scope() && opaque_compiler_extension(command, inputs);
    let preserves_environment = packager.preserves_environment();
    let declared_c = matches!(&packager, super::packaging::DeferredToolchain::C(..));
    if let Some(native) = native
        && let Some(toolchain) =
            prepare_managed_toolchain(&packager, native, command, opaque, preserves_environment)?
    {
        return Ok(toolchain);
    }
    let start = Instant::now();
    let super::packaging::SelectedToolchain {
        package,
        preprocessed_c,
        additional_code,
        installed,
    } = packager.discover(opaque, command, native)?;
    if let Some(search) = package.search {
        if let Some(path) = search.path {
            command.environment.insert(b"PATH".to_vec(), path);
        }
        command.environment.remove(b"LD_LIBRARY_PATH".as_slice());
        if let Some(libraries) = search.libraries {
            command
                .environment
                .insert(b"LD_LIBRARY_PATH".to_vec(), libraries);
        }
    }
    normalize_toolchain_environment(command, preserves_environment, preprocessed_c);
    let prepared = {
        let _interval = TraceInterval::new(IntervalKind::ToolchainDigestCapture);
        if let Some(native) = native {
            native.prepare_toolchain_mapping(package.mapping)?
        } else {
            package.mapping.prepare_with_cache(digests, None)?
        }
    };
    for tree in &installed {
        tree.validate_installation_overlap(&prepared)?;
    }
    let environment = native
        .map(NativePreparation::managed_environment)
        .transpose()?
        .flatten();
    let environment_tree = environment
        .as_ref()
        .map(|environment| environment.layout())
        .transpose()?;
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if let Some(driver) = native.and_then(|native| native.selected_driver.as_ref()) {
        let manifests = std::iter::once(&prepared)
            .chain(&installed)
            .map(PreparedTree::manifest)
            .collect::<Vec<_>>();
        driver.verify_toolchain(
            &manifests,
            environment_tree.as_deref(),
            command.executable.as_bytes(),
        )?;
    }
    debug!(
        "native toolchain preparation took {:.3}s",
        start.elapsed().as_secs_f64()
    );
    let additional_identity = if let Some(environment) = environment {
        // The fixed base includes all its compiler stages; supplemental
        // stage code remains bound by the exact prepared root.
        let mut digest = crate::util::CompilerKeyHasher::new();
        digest.delimiter(b"native-managed-environment-v1");
        digest.update(&environment.id().0);
        digest.update(&prepared.id().0);
        Some(digest.finish())
    } else if declared_c {
        // Static C results must include the complete selected toolchain, not
        // only its executables. Loader configuration and library topology
        // are already present in this immutable tree.
        Some(ContentId(prepared.id().0))
    } else {
        additional_stage_identity(prepared.manifest(), &additional_code)?
    };
    Ok(PreparedToolchain {
        environment: environment_tree,
        tree: prepared,
        installed,
        additional_identity,
        coordinates: package.coordinates,
        runtime_bootstrap: package.runtime_bootstrap,
    })
}

/// Bind supplementary compiler code to the exact prepared tree, not a
/// second read of paths that may have changed since that tree was captured.
fn additional_stage_identity(
    manifest: &TreeManifest,
    paths: &[PathBuf],
) -> Result<Option<ContentId>> {
    if paths.is_empty() {
        return Ok(None);
    }
    let mut digest = crate::util::CompilerKeyHasher::new();
    digest.delimiter(b"native-additional-driver-stages-v2");
    for path in paths {
        let path = TreePath::new(path.strip_prefix("/")?.as_os_str().as_bytes().to_vec())?;
        let entry = manifest
            .entries
            .get(&path)
            .context("selected stage code missing from prepared toolchain")?;
        let entry = match entry {
            TreeEntry::Hardlink(target) => manifest
                .entries
                .get(target)
                .context("missing stage hardlink target")?,
            entry => entry,
        };
        let TreeEntry::File { blob, .. } = entry else {
            anyhow::bail!("selected stage code is not an immutable regular file");
        };
        digest.update(&blob.id.0);
    }
    Ok(Some(digest.finish()))
}

fn extend_compiler_identity(
    mut identity: CompilerResultIdentity,
    additional: Option<ContentId>,
) -> CompilerResultIdentity {
    if let Some(additional) = additional {
        let mut digest = crate::util::CompilerKeyHasher::new();
        digest.delimiter(b"native-extended-compiler-identity-v2");
        digest.update(&identity.semantic.0);
        digest.update(&additional.0);
        identity.semantic = digest.finish();
    }
    identity
}

#[cfg(test)]
#[test]
fn additional_driver_code_binds_exact_prepared_bytes() -> Result<()> {
    use crate::build_runtime::TreeMetadata;
    let base = CompilerResultIdentity {
        semantic: ContentId::of(b"base"),
    };
    assert_eq!(extend_compiler_identity(base, None), base);
    let path = PathBuf::from("/tools/helper");
    let key = TreePath::new(b"tools/helper".to_vec())?;
    let make = |bytes: &[u8]| -> Result<PreparedTree> {
        let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        mapping.add_bytes(
            key.clone(),
            bytes.to_vec(),
            TreeMetadata::compiler_file(0o755),
        )?;
        mapping.prepare()
    };
    let a = make(b"first")?;
    let b = make(b"second")?;
    let first = additional_stage_identity(a.manifest(), std::slice::from_ref(&path))?;
    let second = additional_stage_identity(b.manifest(), std::slice::from_ref(&path))?;
    assert!(first.is_some());
    assert_ne!(first, second);
    assert_ne!(
        extend_compiler_identity(base, first),
        extend_compiler_identity(base, second)
    );
    assert_ne!(extend_compiler_identity(base, first), base);
    assert!(additional_stage_identity(a.manifest(), &[PathBuf::from("/absent")]).is_err());
    Ok(())
}

type PendingLiveLink = (
    crate::build_runtime::wire::LinkRequest,
    BTreeSet<crate::build_runtime::wire::LinkProbe>,
    Arc<link_capture::LinkProbeScope>,
);

/// Invocation-local immutable metadata only. Caller witnesses, source handles
/// and response-file lowering are deliberately not cached here.
struct RuntimeNamespace {
    prepared: PreparedNamespace,
    members: BTreeSet<BuildPath>,
}

impl RuntimeNamespace {
    fn new(prepared: PreparedNamespace) -> Result<Self> {
        let members = prepared
            .members()
            .iter()
            .map(|path| BuildPath::new([b"/", path.as_bytes()].concat()))
            .collect::<Result<_>>()?;
        Ok(Self { prepared, members })
    }
}

/// Reopen an admitted namespace only when a new layer actually changes it.
/// Additional linker and runtime inputs often overlap an already admitted
/// tree, especially when an immutable environment supplies the selected file.
enum ExtensionRoot {
    Existing(Arc<RuntimeNamespace>),
    Composing(PreparedComposition),
}

impl ExtensionRoot {
    fn composition(self) -> PreparedComposition {
        match self {
            Self::Existing(namespace) => namespace.prepared.composition(),
            Self::Composing(composition) => composition,
        }
    }

    fn append(self, layer: TreeLayer, tree: &PreparedTree) -> Result<Self> {
        Ok(Self::Composing(self.composition().append(layer, tree)?))
    }

    fn entry(&self, path: &TreePath) -> (Option<&TreeEntry>, bool) {
        match self {
            Self::Existing(namespace) => (
                namespace.prepared.entry(path),
                namespace.prepared.is_membership(path),
            ),
            Self::Composing(composition) => {
                (composition.entry(path), composition.is_membership(path))
            }
        }
    }

    fn select(&self, prepared: &PreparedTree) -> Result<Vec<TreePath>> {
        let mut selected = Vec::new();
        for (path, entry) in &prepared.manifest().entries {
            let (existing, membership) = self.entry(path);
            let Some(existing) = existing else {
                selected.push(path.clone());
                continue;
            };
            if membership {
                ensure!(
                    matches!(entry, TreeEntry::File { .. }),
                    "runtime directory member changed type"
                );
                selected.push(path.clone());
                continue;
            }
            let equal = match (existing, entry) {
                (TreeEntry::Directory(_), TreeEntry::Directory(_)) => true,
                (
                    TreeEntry::File {
                        blob: a,
                        metadata: am,
                    },
                    TreeEntry::File {
                        blob: b,
                        metadata: bm,
                    },
                ) => a == b && am.mode & 0o100 == bm.mode & 0o100,
                (TreeEntry::Symlink { target: a, .. }, TreeEntry::Symlink { target: b, .. }) => {
                    a == b
                }
                _ => existing == entry,
            };
            ensure!(
                equal,
                "additional native input conflicts with existing snapshot: {path:?}"
            );
        }
        Ok(selected)
    }
}

#[cfg(test)]
#[test]
fn runtime_extension_preserves_admitted_inputs_and_materializes_members() -> Result<()> {
    use crate::build_runtime::TreeMetadata;
    let metadata = TreeMetadata::COMPILER_DIRECTORY;
    let path = |name: &str| TreePath::new(name.as_bytes().to_vec());
    let file = |name: &str, bytes: &[u8], attributes| -> Result<PreparedTree> {
        let mut mapping = MappedTree::new(metadata);
        mapping.add_bytes(path(name)?, bytes.to_vec(), attributes)?;
        mapping.prepare()
    };
    let attributes = TreeMetadata::compiler_file(0o644);
    let first = file("original", b"existing", attributes)?;
    let alias = file("alias", b"existing", attributes)?;
    let member = file("member", b"", TreeMetadata::MEMBERSHIP_FILE)?;
    let mut recipe = TreeRecipe::union(metadata, [first.id(), alias.id()]);
    recipe.hardlinks.insert((path("alias")?, path("original")?));
    let namespace = PreparedComposition::new(recipe, &[first.clone(), alias.clone()])?
        .append(
            TreeLayer {
                tree: member.id(),
                kind: TreeLayerKind::RuntimeMembership,
                source: None,
                destination: None,
            },
            &member,
        )?
        .finish_namespace()?;
    let original = namespace.root().clone();
    let namespace = Arc::new(RuntimeNamespace::new(namespace)?);
    let extension = ExtensionRoot::Existing(Arc::clone(&namespace));
    // Both names already refer to the admitted inode, including the alias
    // whose physical representation was rewritten by cross-layer binding.
    assert_eq!(extension.select(&first)?, Vec::<TreePath>::new());
    assert_eq!(extension.select(&alias)?, Vec::<TreePath>::new());
    assert!(
        extension
            .select(&file("original", b"changed", attributes)?)
            .is_err()
    );
    let materialized = file("member", b"actual bytes", attributes)?;
    assert_eq!(extension.select(&materialized)?, vec![path("member")?]);
    let extended = extension.append(
        TreeLayer {
            tree: materialized.id(),
            kind: TreeLayerKind::RuntimeContent,
            source: None,
            destination: None,
        },
        &materialized,
    )?;
    assert_eq!(extended.select(&materialized)?, Vec::<TreePath>::new());
    let final_root = extended.composition().finish_namespace()?;
    assert_ne!(original.id, final_root.root().id);
    assert_eq!(namespace.prepared.root(), &original);
    assert_eq!(
        final_root.manifest().entries.get(&path("member")?),
        materialized.manifest().entries.get(&path("member")?),
    );
    assert!(!final_root.is_membership(&path("member")?));
    assert_eq!(
        final_root.manifest().entries.get(&path("original")?),
        Some(&TreeEntry::Hardlink(path("alias")?)),
    );
    Ok(())
}

#[derive(Clone)]
struct CachedRuntimeNamespace {
    namespace: Arc<RuntimeNamespace>,
    // Live link extensions defer new alias bindings until the next complete
    // attempt. Other installed namespaces have captured all caller aliases.
    hardlinks_bound: bool,
}

#[derive(Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent execution and artifact delivery policies"
)]
struct CompilerPlan {
    environment: Option<Arc<crate::server::shared::installations::PreparedEnvironment>>,
    runtime_namespace: Option<CachedRuntimeNamespace>,
    live_link_inputs: Option<Arc<link_inputs::LinkInputs>>,
    live_link_source: Option<link_projection::LiveSource>,
    runtime_coordinates: Vec<dist::PathLayout>,
    runtime_link_required: BTreeSet<TreePath>,
    runtime_link_contexts: Vec<ContentId>,
    runtime_closure_audit: runtime_dependencies::ClosureAudit,
    live_companions: crate::build_runtime::wire::LinkOutputs,
    seen_live_companions: crate::build_runtime::wire::LinkOutputs,
    retained_runtime: Option<Box<runtime_dependencies::RetainedRuntimeProof>>,
    runtime_bootstrap: BTreeSet<PathBuf>,
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    probe_bootstrap: Option<super::CCompilerKind>,
    runtime_private_outputs: BTreeSet<BuildPath>,
    runtime_projected_dirs: BTreeSet<BuildPath>,
    runtime_private_roots: BTreeSet<BuildPath>,
    runtime_immutable_roots: BTreeSet<BuildPath>,
    graph_owned_search_dirs: bool,
    spec: ExecutionSpec,
    inputs: Vec<PreparedTree>,
    destinations: BTreeMap<String, PathBuf>,
    codegen_only: BTreeSet<TreePath>,
    link_metadata: BTreeSet<TreePath>,
    link_archives: BTreeSet<TreePath>,
    archive_projections:
        BTreeMap<TreePath, crate::build_runtime::provenance::ArchiveInputProjection>,
    coordinates: crate::build_runtime::provenance::CoordinateMappings,
    codegen_provenance: bool,
    gnu_driver_arguments: bool,
    relocate_split_dwarf: bool,
    gcov_delivery: Option<Arc<super::artifact_relocation::gcov::CoverageDelivery>>,
}

/// Prepared external runtime inputs from a verified current-origin replay.
struct RuntimeReplaySnapshot {
    seed: runtime_dependencies::RuntimeSeedSnapshot,
    // With no live linker planning, retain the composed namespace too.
    // Linker search itself must still be checked in the caller's view.
    restored: Option<Box<CompilerPlan>>,
}

struct WorkingReplaySnapshot {
    producer: crate::build_runtime::wire::WorkingProducer,
    seed: runtime_dependencies::RuntimeSeedSnapshot,
}

impl WorkingReplaySnapshot {
    fn seed_cold(&self, plan: &mut CompilerPlan) -> bool {
        if plan.spec.working_producer != Some(self.producer.action)
            || plan.spec.working_inputs != self.producer.roots
            || !self.seed.current(plan)
        {
            return false;
        }
        let mut candidate = plan.clone();
        if let Err(error) = self.seed.apply(&mut candidate) {
            debug!("retained external working seed conflicts with current producer: {error:#}");
            return false;
        }
        *plan = candidate;
        true
    }
}

enum VerifiedReplay {
    Runtime {
        receipt: Box<crate::build_runtime::wire::RuntimeReplay>,
        snapshot: Option<Box<RuntimeReplaySnapshot>>,
    },
    Working(Box<WorkingReplaySnapshot>),
}

/// A historical observation revalidated against current caller inputs.
struct RevalidatedRuntime {
    plan: CompilerPlan,
    evidence: ContentId,
    incremental_guard: ContentId,
}

type SourcePrefixMaps = [(Vec<u8>, Vec<u8>)];

fn prepare_compiler_identity(
    compiler_result: Option<CompilerResultIdentity>,
    source_prefix_maps: Option<pkg::SourcePrefixMaps>,
    key: &ContentId,
    manifest: &TreeManifest,
    additional_identity: Option<ContentId>,
) -> Result<Option<CompilerResultIdentity>> {
    let compiler_result = match source_prefix_maps {
        Some(maps) => {
            let semantic = source_replay_identity(key, manifest, &maps)?;
            Some(CompilerResultIdentity { semantic })
        }
        None => compiler_result,
    };
    Ok(compiler_result.map(|identity| extend_compiler_identity(identity, additional_identity)))
}

fn source_replay_identity(
    key: &ContentId,
    manifest: &TreeManifest,
    maps: &SourcePrefixMaps,
) -> Result<ContentId> {
    use crate::build_runtime::TreeEntry;
    let canonical = |bytes: &[u8]| {
        maps.iter()
            .rev()
            .find_map(|(from, to)| {
                bytes
                    .strip_prefix(from.as_slice())
                    .map(|suffix| [to.as_slice(), suffix].concat())
            })
            .unwrap_or_else(|| bytes.to_vec())
    };
    let mut files = BTreeMap::new();
    for (path, entry) in &manifest.entries {
        let path = canonical(&[b"/".as_slice(), path.as_bytes()].concat());
        let identity = match entry {
            TreeEntry::Directory(_) => continue,
            TreeEntry::File { blob, metadata } => (0u8, blob.id.0.to_vec(), metadata.mode),
            TreeEntry::Symlink { target, .. } => (1, canonical(target), 0),
            TreeEntry::Hardlink(target) => (
                2,
                canonical(&[b"/".as_slice(), target.as_bytes()].concat()),
                0,
            ),
        };
        if let Some(previous) = files.insert(path, identity.clone()) {
            ensure!(
                previous == identity,
                "conflicting canonical source observations"
            );
        }
    }
    let mut digest = crate::util::CompilerKeyHasher::audited("c-source-replay");
    digest.audit_field("source-replay/frontend");
    digest.delimiter(b"native-original-source-v2");
    super::c::hash_length_prefixed(&mut digest, key.as_bytes());
    digest.audit_field("source-replay/selected-sources");
    digest.update(&(files.len() as u128).to_le_bytes());
    for (path, (kind, content, mode)) in files {
        super::c::hash_length_prefixed(&mut digest, &path);
        digest.update(&[kind]);
        super::c::hash_length_prefixed(&mut digest, &content);
        digest.update(&mode.to_le_bytes());
    }
    Ok(digest.finish())
}

#[cfg(test)]
#[test]
fn original_source_identity_canonicalizes_actual_snapshot_paths() -> Result<()> {
    use crate::build_runtime::{BlobRef, TreeEntry, TreeMetadata, TreePath};
    let identity = |root: &str, data: &[u8], mode: u32| -> Result<_> {
        let mut metadata = TreeMetadata::compiler_file(mode);
        metadata.modified.seconds += 42;
        let manifest = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([
                (
                    TreePath::new(format!("{root}/source.c").into_bytes())?,
                    TreeEntry::File {
                        blob: BlobRef {
                            id: ContentId::of(data),
                            size: u64::try_from(data.len())?,
                        },
                        metadata,
                    },
                ),
                (
                    TreePath::new(format!("{root}/header.h").into_bytes())?,
                    TreeEntry::Symlink {
                        target: format!("/{root}/source.c").into_bytes(),
                        modified: TreeMetadata::COMPILER_DIRECTORY.modified,
                    },
                ),
            ]),
        };
        source_replay_identity(
            &ContentId::of(b"same effective expansion"),
            &manifest,
            &[(format!("/{root}").into_bytes(), b"/canonical".to_vec())],
        )
    };
    let first = identity("checkout-a", b"#define VALUE 42\nVALUE", 0o600)?;
    assert_eq!(
        first,
        identity("checkout-b", b"#define VALUE 42\nVALUE", 0o644)?
    );
    assert_ne!(first, identity("checkout-b", b"42", 0o644)?);
    assert_ne!(
        first,
        identity("checkout-b", b"#define VALUE 42\nVALUE", 0o700)?
    );
    Ok(())
}

/// Preserve the existing JSON diagnostic flags, adding only artifact events.
/// Pretty JSON and human diagnostics do not provide the line protocol.
fn enable_rust_artifact_messages(arguments: &mut Vec<Vec<u8>>) -> bool {
    let mut format = None;
    let mut json = None;
    let mut iter = arguments.iter().enumerate();
    while let Some((index, argument)) = iter.next() {
        match argument.as_slice() {
            b"--error-format" => format = iter.next().map(|(_, value)| value.as_slice()),
            b"--json" => json = iter.next().map(|(index, _)| (index, false)),
            value if value.starts_with(b"--error-format=") => {
                format = value.strip_prefix(b"--error-format=");
            }
            value if value.starts_with(b"--json=") => json = Some((index, true)),
            _ => {}
        }
    }
    if format != Some(b"json") {
        return false;
    }
    if let Some((index, glued)) = json {
        let value = &mut arguments[index];
        let flags = if glued {
            &value[b"--json=".len()..]
        } else {
            value.as_slice()
        };
        if !flags
            .split(|&byte| byte == b',')
            .any(|flag| flag == b"artifacts")
        {
            if !flags.is_empty() {
                value.push(b',');
            }
            value.extend_from_slice(b"artifacts");
        }
    } else {
        arguments.push(b"--json=artifacts".to_vec());
    }
    true
}

#[test]
fn internal_rust_artifact_messages_preserve_diagnostic_format() {
    for (before, after) in [
        (
            vec!["--error-format=json", "--json=diagnostic-rendered-ansi"],
            vec![
                "--error-format=json",
                "--json=diagnostic-rendered-ansi,artifacts",
            ],
        ),
        (
            vec!["--error-format", "json", "--json", "diagnostic-short"],
            vec![
                "--error-format",
                "json",
                "--json",
                "diagnostic-short,artifacts",
            ],
        ),
        (
            vec!["--error-format=json"],
            vec!["--error-format=json", "--json=artifacts"],
        ),
    ] {
        let mut args = before.iter().map(|arg| arg.as_bytes().to_vec()).collect();
        assert!(enable_rust_artifact_messages(&mut args));
        assert_eq!(
            args,
            after
                .iter()
                .map(|arg| arg.as_bytes().to_vec())
                .collect::<Vec<_>>()
        );
        assert!(enable_rust_artifact_messages(&mut args));
        assert_eq!(
            args,
            after
                .iter()
                .map(|arg| arg.as_bytes().to_vec())
                .collect::<Vec<_>>()
        );
    }
    let mut args = vec![b"--error-format=pretty-json".to_vec()];
    assert!(!enable_rust_artifact_messages(&mut args));
    assert_eq!(args, vec![b"--error-format=pretty-json".to_vec()]);
}

impl CompilerPlan {
    fn current_namespace(&self) -> Option<&CachedRuntimeNamespace> {
        self.runtime_namespace
            .as_ref()
            .filter(|cached| cached.namespace.prepared.root() == &self.spec.root)
    }

    fn runtime_namespace(&mut self) -> Result<Arc<RuntimeNamespace>> {
        if let Some(cached) = self.current_namespace() {
            log::trace!(target: "sccache_namespace", "reuse verified declaration");
            return Ok(Arc::clone(&cached.namespace));
        }
        let prepared = PreparedComposition::new(self.spec.root.recipe.clone(), &self.inputs)?
            .finish_namespace()?;
        self.spec.root.verify(prepared.root().id)?;
        let namespace = Arc::new(RuntimeNamespace::new(prepared)?);
        self.runtime_namespace = Some(CachedRuntimeNamespace {
            namespace: Arc::clone(&namespace),
            hardlinks_bound: false,
        });
        Ok(namespace)
    }

    fn install_namespace(
        &mut self,
        prepared: PreparedNamespace,
        hardlinks_bound: bool,
    ) -> Result<()> {
        let root = prepared.root().clone();
        self.runtime_namespace = if self.spec.runtime_dependencies.observes() {
            Some(CachedRuntimeNamespace {
                namespace: Arc::new(RuntimeNamespace::new(prepared)?),
                hardlinks_bound,
            })
        } else {
            None
        };
        self.spec.root = root;
        Ok(())
    }

    fn install_composition(
        &mut self,
        composition: PreparedComposition,
        hardlinks_bound: bool,
    ) -> Result<()> {
        if self.spec.runtime_dependencies.observes() {
            self.install_namespace(composition.finish_namespace()?, hardlinks_bound)
        } else {
            self.spec.root = composition.finish()?;
            self.runtime_namespace = None;
            Ok(())
        }
    }

    // Only normalized Rust invocations have delivery-only artifact messages.
    // Keep early eligibility outside the semantic result key, and do not
    // change user-visible diagnostics or exact-output compiler actions.
    fn enable_early_metadata(&mut self) -> Result<()> {
        if self.spec.rust_argument_offset.is_none()
            || !self.spec.outputs.values().any(|output| {
                output.required
                    && output.kind == OutputKind::File
                    && output
                        .path
                        .as_path()
                        .extension()
                        .is_some_and(|ext| ext == "rlib")
            })
        {
            return Ok(());
        }
        let mut names = BTreeSet::new();
        for (name, output) in &self.spec.outputs {
            if !output.required
                || output.kind != OutputKind::File
                || output
                    .path
                    .as_path()
                    .extension()
                    .is_none_or(|ext| ext != "rmeta")
            {
                continue;
            }
            let Some(parent) = self.destinations.get(name).and_then(|path| path.parent()) else {
                continue;
            };
            if parent.is_dir()
                && crate::build_runtime::intermediate_fs::intermediate_session(parent)?.is_some()
            {
                names.insert(name.clone());
            }
        }
        if !names.is_empty() && enable_rust_artifact_messages(&mut self.spec.command.arguments) {
            self.spec.early_outputs = names;
        }
        Ok(())
    }

    fn configure_delivery(&mut self, stdin: Option<&[u8]>, early_metadata: bool) -> Result<()> {
        if let Some(stdin) = stdin {
            self.attach_stdin(stdin)?;
        }
        if early_metadata {
            self.enable_early_metadata()?;
        }
        Ok(())
    }

    fn attach_stdin(&mut self, bytes: &[u8]) -> Result<()> {
        use crate::build_runtime::{BlobRef, CommandInput, MappedTree, TreeMetadata};
        let blob = BlobRef {
            id: ContentId::of(bytes),
            size: u64::try_from(bytes.len())?,
        };
        let metadata = crate::build_runtime::TreeMetadata::COMPILER_DIRECTORY;
        let mut mapping = MappedTree::new(metadata);
        mapping.add_bytes(
            TreePath::new(b"stdin".to_vec())?,
            bytes.to_vec(),
            TreeMetadata {
                mode: 0o444,
                ..metadata
            },
        )?;
        let tree = mapping.prepare()?;
        self.spec.command.stdin = Some(CommandInput {
            tree: tree.id(),
            blob,
        });
        if !self.inputs.iter().any(|input| input.id() == tree.id()) {
            self.inputs.push(tree);
        }
        self.spec.validate()
    }

    fn remove_stdin(&mut self) {
        if let Some(input) = self.spec.command.stdin.take()
            && !self.spec.input_trees().contains(&input.tree)
        {
            self.inputs.retain(|tree| tree.id() != input.tree);
        }
    }

    /// Classify live worker contents separately from caller-owned inputs.
    /// A generated file may be absent from admission or may replace an
    /// admitted file; the runtime receipt independently binds original
    /// caller bytes and namespace operations that were actually observed.
    fn generated_paths(
        &self,
        invocation: &link_capture::CapturedInvocation,
        scope: &link_capture::LinkProbeScope,
        replay: Option<&crate::build_runtime::wire::RuntimeSeed>,
    ) -> Result<BTreeSet<PathBuf>> {
        let mut recipe = self.spec.root.recipe.clone();
        let mut working_recipe = recipe.clone();
        (working_recipe.layers, recipe.layers) = std::mem::take(&mut recipe.layers)
            .into_iter()
            .partition(|layer| {
                layer
                    .destination
                    .as_ref()
                    .is_some_and(|path| self.spec.working_inputs.contains(path))
            });
        let immutable = crate::build_runtime::PreparedPathLookup::new(&recipe, &self.inputs)?;
        let working = if working_recipe.layers.is_empty() {
            None
        } else {
            Some(crate::build_runtime::PreparedPathLookup::new(
                &working_recipe,
                &self.inputs,
            )?)
        };
        let mut generated = BTreeSet::new();
        for (operand, resolved) in &invocation.existing_paths {
            let path = BuildPath::new(resolved.as_os_str().as_bytes().to_vec())?;
            if invocation.modified_input(resolved) {
                ensure!(
                    self.spec.runtime_dependencies.observes()
                        && scope.contains_writable_path(&path),
                    "modified linker input requires an observed writable namespace"
                );
                generated.extend([operand.clone(), resolved.clone()]);
                continue;
            }
            if self.spec.runtime_dependencies.observes() && scope.generated_alias(operand, &path)? {
                // A codegen-created alias can name an admitted immutable
                // input. The actual lookup receipt binds its referent;
                // only the alias spelling is private to the worker.
                generated.insert(operand.clone());
            }
            if !scope.contains_writable_path(&path) || path.as_bytes() == b"/" {
                continue;
            }
            let admitted = if let Some(admitted) = scope.explicit_mount_contains(&path) {
                admitted
            } else {
                let relative = TreePath::new(path.as_bytes()[1..].to_vec())?;
                // The replay starts from provisional admission, not the
                // final attempt. A pathname retained in its approved caller
                // seed was already admitted when the worker observed it.
                // Requalify it through the current origin linker closure
                // instead of treating its recorded snapshot as generated.
                // Working input layers overlay ordinary caller directories.
                // A dependency archive beside generated codegen outputs is
                // still caller-owned; only actual generated entries lose
                // the authority of a historical seed.
                let retained = replay.is_some_and(|seed| {
                    seed.content.contains(&relative) || seed.membership.contains(&relative)
                }) && !working
                    .as_ref()
                    .map_or(Ok(false), |working| working.contains(&relative))?;
                retained || immutable.contains(&relative)?
            };
            if !admitted {
                generated.extend([operand.clone(), resolved.clone()]);
            }
        }
        Ok(generated)
    }

    fn declare_caller_outputs(&mut self, cwd: &Path, outputs: Vec<PathBuf>) -> Result<()> {
        let coordinates = self
            .runtime_coordinates
            .first()
            .context("missing caller coordinates")?;
        for path in outputs {
            let path = cwd.join(path);
            let parent = path
                .parent()
                .context("missing caller output parent")?
                .canonicalize()?;
            let name = path.file_name().context("missing caller output name")?;
            let logical = coordinates.runtime_logical_path(&parent.join(name));
            self.runtime_private_outputs
                .insert(BuildPath::new(logical.as_os_str().as_bytes().to_vec())?);
        }
        Ok(())
    }

    /// The actual linker command supplies output roles, including implicit
    /// sidecars not reported by rustc's file-names query. These outputs are
    /// newly produced in the worker view, not dependencies on prior delivery.
    fn declare_link_outputs(
        &mut self,
        outputs: &link_inputs::auxiliary::AuxiliaryOutputs,
        companions: &link_inputs::auxiliary::AuxiliaryOutputs,
        cwd: &Path,
    ) -> Result<()> {
        let layout = runtime_dependencies::link_output_layout(self, outputs, companions, cwd)?;
        self.runtime_private_outputs.extend(layout.private);
        if layout.companions.is_empty() {
            return Ok(());
        }
        for (path, (destination, required)) in layout.companions {
            let name = crate::build_runtime::wire::link_output_name(&path);
            let declared = OutputSpec {
                path,
                required,
                kind: OutputKind::File,
            };
            if let Some((existing_name, output)) = self
                .spec
                .outputs
                .iter_mut()
                .find(|(_, output)| output.path == declared.path)
            {
                ensure!(
                    output.kind == OutputKind::File,
                    "linker companion conflicts with an existing output"
                );
                if existing_name != &name {
                    ensure!(
                        !required || output.required,
                        "linker companion conflicts with existing output presence"
                    );
                    output.required |= required;
                    continue;
                }
                output.required |= required;
            } else {
                self.spec.outputs.insert(name.clone(), declared.clone());
            }
            if let Some(previous) = self.destinations.insert(name.clone(), destination.clone()) {
                ensure!(
                    previous == destination,
                    "linker companion destination changed"
                );
            }
            self.live_companions
                .insert(name.clone(), self.spec.outputs[&name].clone());
            self.seen_live_companions
                .entry(name)
                .and_modify(|previous| previous.required |= required)
                .or_insert(declared);
        }
        self.spec.validate()
    }

    /// Remove provisional outputs from completed earlier attempts that the
    /// current execution did not select. A fresh attempt must establish the
    /// resulting smaller writable namespace before its receipt is approved.
    fn finish_live_companions(&mut self) -> Result<bool> {
        if self.live_companions == self.seen_live_companions {
            return Ok(false);
        }
        for (name, previous) in &self.live_companions {
            if let Some(current) = self.seen_live_companions.get(name) {
                self.spec.outputs.insert(name.clone(), current.clone());
            } else {
                self.spec.outputs.remove(name);
                self.destinations.remove(name);
                self.runtime_private_outputs.remove(&previous.path);
            }
        }
        self.live_companions.clone_from(&self.seen_live_companions);
        self.spec.validate()?;
        Ok(true)
    }

    /// Preserve the actual linker dependency selection and all independently
    /// declared non-source inputs. Drop codegen-only file entries from the
    /// original compiler input layer without reopening or transferring them.
    fn project_link_sources(
        &mut self,
        required: &BTreeSet<TreePath>,
        project_metadata: bool,
    ) -> Result<()> {
        if self.codegen_only.is_empty() && (!project_metadata || self.link_metadata.is_empty()) {
            return Ok(());
        }
        let source = &self.inputs[1];
        let paths = source
            .manifest()
            .entries
            .keys()
            .filter(|path| {
                required.contains(*path)
                    || !(self.codegen_only.contains(*path)
                        || project_metadata && self.link_metadata.contains(*path))
            })
            .cloned()
            .collect::<Vec<_>>();
        self.replace_link_source(source.select_paths(paths)?)
    }

    fn replace_link_source(&mut self, projected: PreparedTree) -> Result<()> {
        let previous = self.inputs[1].id();
        if previous == projected.id() {
            return Ok(());
        }
        let mut recipe = self.spec.root.recipe.clone();
        let layer = recipe
            .layers
            .get_mut(1)
            .context("missing compiler input layer")?;
        ensure!(
            layer.tree == previous && layer.source.is_none() && layer.destination.is_none(),
            "unexpected compiler input layer"
        );
        layer.tree = projected.id();
        self.inputs[1] = projected;
        if self.spec.runtime_dependencies.observes() {
            recipe.hardlinks.clear();
            recipe.capture_hardlinks(&self.inputs)?;
        }
        self.install_composition(PreparedComposition::new(recipe, &self.inputs)?, true)?;
        self.spec.compiler_result = None;
        self.spec.validate()
    }

    /// Keep compiler-qualified link candidates outside provisional admission.
    /// Their exact original snapshots stay at the origin until the observed
    /// linker or independent runtime access establishes a need for them.
    /// This also lets a receipt be reconsidered when only discarded archive
    /// metadata has changed, rather than salting admission with unused bytes.
    fn prepare_live_link_source(&mut self) -> Result<()> {
        let source = &self.inputs[1];
        let requested = self
            .link_metadata
            .union(&self.link_archives)
            .cloned()
            .collect();
        let others = self
            .inputs
            .iter()
            .enumerate()
            .filter_map(|(index, tree)| (index != 1).then_some(tree))
            .collect::<Vec<_>>();
        let eligible = link_projection::eligible_source_paths(source, &requested, &others);
        if eligible.is_empty() {
            return Ok(());
        }
        let exact = source.select_paths(eligible.iter().cloned())?;
        let immutable = source.select_paths(
            source
                .manifest()
                .entries
                .keys()
                .filter(|path| !eligible.contains(*path))
                .cloned(),
        )?;
        let metadata = self
            .link_metadata
            .intersection(&eligible)
            .cloned()
            .collect();
        let archives = self
            .link_archives
            .intersection(&eligible)
            .cloned()
            .collect();
        self.replace_link_source(immutable)?;
        self.live_link_source = Some(link_projection::LiveSource::new(exact, metadata, archives));
        self.spec.validate()
    }

    fn project_live_link_source(
        &mut self,
        captured: &mut link_inputs::CapturedInputs,
        native: Option<&NativePreparation>,
    ) -> Result<()> {
        let Some(source) = self.live_link_source.as_mut() else {
            return Ok(());
        };
        let active = self
            .spec
            .root
            .recipe
            .layers
            .iter()
            .filter(|layer| !layer.kind.is_link_source() && !layer.kind.is_membership())
            .map(|layer| layer.tree)
            .collect::<BTreeSet<_>>();
        let others = self
            .inputs
            .iter()
            .filter(|tree| active.contains(&tree.id()))
            .collect::<Vec<_>>();
        let update = source.observe(captured, &others, native)?;
        self.install_live_link_source(update)
    }

    fn restore_independent_link_source(&mut self, tree: &PreparedTree) -> Result<()> {
        if let Some(source) = &mut self.live_link_source
            && let Some(update) = source.restore_independent(tree, &self.archive_projections)?
        {
            self.install_live_link_source(update)?;
        }
        Ok(())
    }

    fn finish_live_link_source(
        &mut self,
        actual: &BTreeSet<TreePath>,
        observed: &BTreeSet<TreePath>,
    ) -> Result<bool> {
        let previous = self.spec.root.id;
        if let Some(source) = &mut self.live_link_source
            && let Some(update) =
                source.finish_attempt(actual, observed, &self.archive_projections)?
        {
            self.install_live_link_source(update)?;
        }
        Ok(self.spec.root.id != previous)
    }

    fn install_live_link_source(
        &mut self,
        update: link_projection::LinkSourceUpdate,
    ) -> Result<()> {
        let mut recipe = self.spec.root.recipe.clone();
        let previous = recipe
            .layers
            .iter()
            .filter(|layer| layer.kind.is_link_source())
            .cloned()
            .collect::<Vec<_>>();
        let mut next = Vec::new();
        for (kind, tree) in [
            (TreeLayerKind::RuntimeLinkSource, update.exact),
            (TreeLayerKind::RuntimeLinkProjection, update.projected),
        ] {
            if tree.manifest().entries.is_empty() {
                continue;
            }
            let id = tree.id();
            next.push(TreeLayer {
                tree: id,
                kind,
                source: None,
                destination: None,
            });
            // Every newly referenced tree must reach the origin input
            // provider, even if a previous attempt admitted the same ID.
            if !previous.iter().any(|layer| layer.tree == id) {
                self.inputs.push(tree);
            }
        }
        if previous != next {
            recipe.layers.retain(|layer| !layer.kind.is_link_source());
            recipe.layers.extend(next);
            recipe.hardlinks.clear();
            recipe.capture_hardlinks(&self.inputs)?;
            self.install_composition(PreparedComposition::new(recipe, &self.inputs)?, true)?;
        }
        self.archive_projections = update.provenance;
        self.spec.validate()
    }

    /// Append the directory topology and discovered content as one new
    /// immutable namespace. No intermediate membership-only root is used.
    fn extend_runtime_inputs(&mut self, members: PreparedTree, tree: PreparedTree) -> Result<()> {
        self.restore_independent_link_source(&tree)?;
        if !self.extend_layers(
            Some(members),
            vec![tree],
            TreeLayerKind::RuntimeContent,
            true,
        )? {
            self.bind_runtime_hardlinks()?;
        }
        Ok(())
    }

    /// Extend a completed root using its existing snapshot as the authority.
    /// Link closure discovery uses toolchain-package metadata normalization.
    /// Both use the deterministic compiler input metadata contract.
    /// Require the same content and normalized executable class;
    /// never silently replace a different inode's content or symlink target.
    fn extend_inputs(&mut self, additional: Vec<PreparedTree>) -> Result<()> {
        self.extend_inputs_inner(
            additional,
            TreeLayerKind::Immutable,
            self.spec.runtime_dependencies.observes(),
        )
    }

    /// Bind the origin's decisions for a live linker, separately from
    /// compiler-produced arguments and environment already determined by
    /// the observed parent. Raw generated temporary names are not new
    /// caller inputs, but an origin-selected loader search path is.
    fn bind_live_link_context(
        &mut self,
        capture: &link_capture::CapturedInvocation,
        command: &CommandSpec,
    ) -> Result<()> {
        let original = capture
            .environment
            .iter()
            .map(|(name, value)| (name.as_os_str().as_bytes(), value.as_os_str().as_bytes()))
            .collect::<BTreeMap<_, _>>();
        let names = original
            .keys()
            .copied()
            .chain(command.environment.keys().map(Vec::as_slice))
            .collect::<BTreeSet<_>>();
        let differences = names
            .into_iter()
            .filter_map(|name| {
                let before = original.get(name).copied();
                let after = command.environment.get(name).map(Vec::as_slice);
                (before != after).then_some((name, after))
            })
            .collect::<BTreeMap<_, _>>();
        let bytes = sccache_binary_codec::encoding().encode(&(&command.executable, differences))?;
        let mut digest = crate::util::CompilerKeyHasher::new();
        digest.delimiter(b"native-live-link-context-v1");
        digest.update(&bytes);
        self.runtime_link_contexts.push(digest.finish());
        Ok(())
    }

    fn resolve_live_link_round(
        &mut self,
        native: &NativePreparation,
        request: crate::build_runtime::wire::LinkRequest,
        scope: Arc<link_capture::LinkProbeScope>,
        pending: &mut Option<PendingLiveLink>,
    ) -> Result<crate::build_runtime::wire::DependencyDecision> {
        use crate::build_runtime::wire::DependencyDecision;
        match self.resolve_live_link(native, &request, Arc::clone(&scope), None) {
            Ok(command) => Ok(DependencyDecision::Link(Box::new(command))),
            Err(error) => {
                let Some(need) = error.downcast_ref::<link_capture::NeedLinkProbe>() else {
                    return Err(error);
                };
                ensure!(
                    !need.0.is_empty()
                        && need
                            .0
                            .iter()
                            .all(|probe| !request.snapshots.contains_key(probe)),
                    "repeated or empty linker response demand"
                );
                let probes = need.0.clone();
                *pending = Some((request, probes.clone(), scope));
                Ok(DependencyDecision::LinkSnapshot(probes))
            }
        }
    }

    fn resolve_live_link(
        &mut self,
        native: &NativePreparation,
        request: &crate::build_runtime::wire::LinkRequest,
        scope: Arc<link_capture::LinkProbeScope>,
        replay: Option<&crate::build_runtime::wire::RuntimeSeed>,
    ) -> Result<CommandSpec> {
        let inputs = Arc::clone(
            self.live_link_inputs
                .as_ref()
                .context("missing live linker inputs")?,
        );
        let mut capture = link_capture::CapturedInvocation::from_request(request)?;
        let generated = self.generated_paths(&capture, &scope, replay)?;
        capture.configure_live_scope(generated.clone(), scope)?;
        let mut prepared = inputs.prepare_captured(
            &capture,
            &generated,
            &native.client.toolchain_digests,
            Some(native),
            self.live_link_source.as_ref().map_or_else(
                link_inputs::ProjectionRequest::default,
                link_projection::LiveSource::request,
            ),
        )?;
        let command = prepared.live_command(&capture, &self.spec.command)?;
        if self.spec.runtime_dependencies.observes() {
            self.bind_live_link_context(&capture, &command)?;
        }

        let kind = if self.spec.runtime_dependencies.observes() {
            // Keep the preflight closure of the linkers actually invoked
            // in this attempt. Earlier provisional linker selections may
            // be removed by the final receipt, just like observed inputs.
            self.runtime_link_required.extend(
                prepared
                    .trees
                    .iter()
                    .flat_map(|tree| tree.manifest().entries.keys().cloned()),
            );
            TreeLayerKind::RuntimeContent
        } else {
            TreeLayerKind::Immutable
        };
        self.project_live_link_source(&mut prepared, Some(native))?;
        self.runtime_coordinates.push(prepared.coordinates);
        self.extend_inputs_inner(prepared.trees, kind, false)?;
        self.declare_link_outputs(&prepared.outputs, &prepared.linker_companions, &capture.cwd)?;
        Ok(command)
    }

    fn resolve_runtime_attempt(
        &mut self,
        native: &NativePreparation,
        receipt: &crate::build_runtime::runtime_receipt::RuntimeReceipt,
        attempt_root: crate::build_runtime::TreeId,
        attempt_outputs: &crate::build_runtime::wire::LinkOutputs,
    ) -> Result<crate::build_runtime::wire::DependencyDecision> {
        use crate::build_runtime::wire::DependencyDecision;
        if self.spec.root.id != attempt_root || &self.live_companions != attempt_outputs {
            // Establish changed inode equivalences only before the next
            // complete attempt, never in the current live namespace.
            self.bind_runtime_hardlinks()?;
            return Ok(DependencyDecision::Retry);
        }
        if receipt.incremental_guard.is_none() && self.finish_live_companions()? {
            return Ok(DependencyDecision::Retry);
        }
        runtime_dependencies::resolve(self, Some(native), receipt)
    }

    /// The provisional action remains unchanged for cache lookup and
    /// producer coalescing. Only an admitted miss establishes bootstrap
    /// inputs, before the worker executes anything.
    fn preflight_runtime(
        &mut self,
        native: Option<&NativePreparation>,
        proof: Option<&crate::build_runtime::wire::IncrementalProof>,
        replay: Option<&crate::build_runtime::wire::RuntimeReplay>,
        snapshot: Option<&RuntimeReplaySnapshot>,
    ) -> Result<crate::build_runtime::wire::DependencyDecision> {
        use crate::build_runtime::wire::DependencyDecision;
        let retained = proof.and_then(|proof| {
            self.revalidate_runtime_seed(
                native,
                &proof.replay,
                snapshot.filter(|_| replay == Some(&proof.replay)),
            )
            .map(|verified| (proof, verified))
        });
        let retained_cold = if let Some((proof, mut verified)) = retained {
            let reuse = verified.incremental_guard == proof.guard;
            debug!(
                "incremental preflight: prior guard {:?}, replay guard {:?}, reuse {reuse}",
                proof.guard, verified.incremental_guard
            );
            if reuse {
                let link_contexts = std::mem::take(&mut verified.plan.runtime_link_contexts);
                let link_required = std::mem::take(&mut verified.plan.runtime_link_required);
                verified.plan.retained_runtime =
                    Some(Box::new(runtime_dependencies::RetainedRuntimeProof {
                        proof: proof.clone(),
                        evidence: verified.evidence,
                        link_contexts,
                        link_required,
                    }));
                *self = verified.plan;
                return Ok(DependencyDecision::Preflight { reuse: true });
            }
            Some(verified.plan)
        } else {
            None
        };
        // A distinct result-discovery receipt is scoped to this provisional
        // action, rather than the broader incremental family. Prefer its
        // revalidated closure if available, but never replay the same proof
        // twice or discard a valid retained closure on a failed alternative.
        let discovery = replay
            .filter(|replay| proof.is_none_or(|proof| &proof.replay != *replay))
            .and_then(|replay| self.revalidate_runtime_seed(native, replay, snapshot));
        if !discovery.is_some_and(|verified| self.seed_cold_runtime(verified.plan))
            && !retained_cold.is_some_and(|candidate| self.seed_cold_runtime(candidate))
        {
            #[cfg(all(
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            if let Some(kind) = self.probe_bootstrap {
                let toolchain =
                    super::c::CToolchainPackager::probe_bootstrap(kind, &self.spec.command)?;
                let tree = match native {
                    Some(native) => native.prepare_toolchain_mapping(toolchain.mapping)?,
                    None => toolchain.mapping.prepare()?,
                };
                self.extend_inputs_inner(vec![tree], TreeLayerKind::RuntimeContent, true)?;
                self.runtime_bootstrap.extend(toolchain.runtime_bootstrap);
            }
            runtime_dependencies::seed_bootstrap(self, native)?;
        }
        Ok(DependencyDecision::Preflight { reuse: false })
    }

    /// Revalidate both kinds of historical observations in isolation before
    /// admitting the next attempt. Closure verification and work-product
    /// authorization are separate decisions.
    fn revalidate_runtime_seed(
        &self,
        native: Option<&NativePreparation>,
        replay: &crate::build_runtime::wire::RuntimeReplay,
        snapshot: Option<&RuntimeReplaySnapshot>,
    ) -> Option<RevalidatedRuntime> {
        use crate::build_runtime::wire::DependencyDecision;
        let mut candidate = self.clone();
        match candidate.replay_runtime_captured(native, replay, snapshot, false) {
            Ok((
                DependencyDecision::Verified {
                    evidence,
                    incremental_guard,
                    ..
                },
                _,
            )) => Some(RevalidatedRuntime {
                plan: candidate,
                evidence,
                incremental_guard,
            }),
            Ok((decision, _)) => {
                debug!("runtime replay seed no longer verifies: {decision:?}");
                None
            }
            Err(error) => {
                debug!("runtime replay seed changed before preflight: {error:#}");
                None
            }
        }
    }

    /// A historical linker invocation may seed bytes, but not output roles,
    /// link evidence, or incremental work-product authority.
    fn seed_cold_runtime(&mut self, candidate: Self) -> bool {
        let mut spec = self.spec.clone();
        spec.root = candidate.spec.root;
        if let Err(error) = spec.validate() {
            debug!("runtime replay root cannot seed cold execution: {error:#}");
            return false;
        }
        self.spec = spec;
        self.inputs = candidate.inputs;
        self.runtime_namespace = candidate.runtime_namespace;
        self.runtime_coordinates = candidate.runtime_coordinates;
        // A replay's root and archive representations form one transaction.
        self.live_link_source = candidate.live_link_source;
        self.archive_projections = candidate.archive_projections;
        debug!("verified runtime replay seeded cold execution");
        true
    }

    /// The historical manifest is used only while validating a cache-hit
    /// candidate. An exact-result miss resets the dependency transaction
    /// before admitting any worker, which must receive the current tree.
    #[cfg(test)]
    fn replay_working_runtime(
        &mut self,
        native: &NativePreparation,
        replay: &crate::build_runtime::wire::WorkingRuntimeReplay,
    ) -> Result<crate::build_runtime::wire::DependencyDecision> {
        self.replay_working_runtime_captured(native, replay, false)
            .map(|(decision, _)| decision)
    }

    fn replay_working_runtime_captured(
        &mut self,
        native: &NativePreparation,
        replay: &crate::build_runtime::wire::WorkingRuntimeReplay,
        retain: bool,
    ) -> Result<(
        crate::build_runtime::wire::DependencyDecision,
        Option<WorkingReplaySnapshot>,
    )> {
        ensure!(
            self.spec.working_producer == Some(replay.producer.action)
                && self.spec.working_inputs == replay.producer.roots
                && replay.trees.keys().eq(self.spec.working_inputs.iter()),
            "working producer replay does not match current action"
        );
        let mut recipe = self.spec.root.recipe.clone();
        let witness = ReferenceBlobProvider::new(|_| {
            anyhow::bail!("historical working manifest is lookup-only")
        });
        for layer in &mut recipe.layers {
            if let Some(tree) = layer
                .destination
                .as_ref()
                .and_then(|path| replay.trees.get(path))
            {
                let id = tree.id()?;
                if id != layer.tree {
                    if !self.inputs.iter().any(|input| input.id() == id) {
                        self.inputs
                            .push(PreparedTree::from_references(tree.clone(), &witness)?);
                    }
                    layer.tree = id;
                }
            }
        }
        self.install_composition(PreparedComposition::new(recipe, &self.inputs)?, false)?;
        let (decision, snapshot) =
            self.replay_runtime_captured(Some(native), &replay.runtime, None, retain)?;
        let snapshot =
            snapshot.and_then(
                |snapshot| match snapshot.seed.external(&replay.producer.roots) {
                    Ok(seed) => Some(WorkingReplaySnapshot {
                        producer: replay.producer.clone(),
                        seed,
                    }),
                    Err(error) => {
                        debug!("could not retain external working seed: {error:#}");
                        None
                    }
                },
            );
        Ok((decision, snapshot))
    }

    #[cfg(test)]
    fn replay_runtime(
        &mut self,
        native: Option<&NativePreparation>,
        replay: &crate::build_runtime::wire::RuntimeReplay,
    ) -> Result<crate::build_runtime::wire::DependencyDecision> {
        self.replay_runtime_captured(native, replay, None, false)
            .map(|(decision, _)| decision)
    }

    fn replay_runtime_captured(
        &mut self,
        native: Option<&NativePreparation>,
        replay: &crate::build_runtime::wire::RuntimeReplay,
        previous: Option<&RuntimeReplaySnapshot>,
        retain: bool,
    ) -> Result<(
        crate::build_runtime::wire::DependencyDecision,
        Option<RuntimeReplaySnapshot>,
    )> {
        ensure!(
            self.spec.runtime_dependencies.observes(),
            "runtime replay requires observed action"
        );
        let restored = previous.and_then(|snapshot| {
            snapshot
                .restored
                .as_deref()
                .filter(|_| snapshot.seed.current(self))
        });
        let seed = if let Some(restored) = restored {
            *self = restored.clone();
            log::trace!(target: "sccache_namespace", "reuse reconstructed runtime replay namespace");
            None
        } else {
            if let Some(source) = &mut self.live_link_source {
                source.constrain_replay(&replay.seed);
            }
            for request in &replay.links {
                self.resolve_live_link(
                    native.context("missing linker preparation for replay")?,
                    request,
                    Arc::new(link_capture::LinkProbeScope::new(self)?),
                    Some(&replay.seed),
                )?;
            }
            if let Some(snapshot) = previous
                .filter(|snapshot| snapshot.restored.is_none() && snapshot.seed.current(self))
            {
                snapshot.seed.apply(self)?;
                log::trace!(target: "sccache_namespace", "reuse prepared runtime seed layers");
                None
            } else {
                runtime_dependencies::restore_seed_captured(self, native, &replay.seed, retain)?
            }
        };
        let mut receipt = replay.receipt.clone();
        // Replaying an approved result does not restore an incremental
        // seed. Its original work-product proof was checked at publication.
        receipt.incremental_guard = None;
        // Reconcile current negative lookups and directory observations even
        // when all previously captured file bytes are still current.
        let decision = runtime_dependencies::resolve(self, native, &receipt)?;
        let snapshot = seed
            .filter(|_| {
                matches!(
                    decision,
                    crate::build_runtime::wire::DependencyDecision::Verified { .. }
                )
            })
            .map(|seed| RuntimeReplaySnapshot {
                seed,
                restored: (replay.links.is_empty() && self.spec.working_inputs.is_empty())
                    .then(|| Box::new(self.clone())),
            });
        Ok((decision, snapshot))
    }

    fn bind_runtime_hardlinks(&mut self) -> Result<()> {
        if self
            .current_namespace()
            .is_some_and(|cached| cached.hardlinks_bound)
        {
            return self.spec.validate();
        }
        let mut recipe = self.spec.root.recipe.clone();
        recipe.capture_hardlinks(&self.inputs)?;
        if recipe != self.spec.root.recipe {
            let composition = self
                .runtime_namespace()?
                .prepared
                .rebind(recipe.hardlinks)?;
            self.install_composition(composition, true)?;
        } else if let Some(cached) = &mut self.runtime_namespace
            && cached.namespace.prepared.root() == &self.spec.root
        {
            cached.hardlinks_bound = true;
        }
        self.spec.validate()
    }

    fn extend_inputs_inner(
        &mut self,
        additional: Vec<PreparedTree>,
        kind: TreeLayerKind,
        bind_hardlinks: bool,
    ) -> Result<()> {
        self.extend_layers(None, additional, kind, bind_hardlinks)
            .map(|_| ())
    }

    fn extend_layers(
        &mut self,
        membership: Option<PreparedTree>,
        additional: Vec<PreparedTree>,
        kind: TreeLayerKind,
        bind_hardlinks: bool,
    ) -> Result<bool> {
        let membership = membership.filter(|tree| !tree.manifest().entries.is_empty());
        if membership.is_none()
            && additional
                .iter()
                .all(|tree| tree.manifest().entries.is_empty())
        {
            if !additional.is_empty() && !kind.is_runtime() {
                self.spec.compiler_result = None;
            }
            self.spec.validate()?;
            return Ok(false);
        }
        let mut root = if self.spec.runtime_dependencies.observes() {
            ExtensionRoot::Existing(self.runtime_namespace()?)
        } else {
            ExtensionRoot::Composing(PreparedComposition::new(
                self.spec.root.recipe.clone(),
                &self.inputs,
            )?)
        };
        let mut added = Vec::new();
        if let Some(tree) = membership {
            root = root.append(
                TreeLayer {
                    tree: tree.id(),
                    kind: TreeLayerKind::RuntimeMembership,
                    source: None,
                    destination: None,
                },
                &tree,
            )?;
            added.push(tree);
        }
        for prepared in additional {
            let selected = root.select(&prepared)?;
            if selected.is_empty() {
                continue;
            }
            let prepared = prepared.select_paths(selected)?;
            root = root.append(
                TreeLayer {
                    kind,
                    tree: prepared.id(),
                    source: None,
                    destination: None,
                },
                &prepared,
            )?;
            added.push(prepared);
        }
        let changed = !added.is_empty();
        if changed {
            let mut root = root.composition();
            if bind_hardlinks {
                root.capture_hardlinks(self.inputs.iter().chain(&added))?;
            }
            self.install_composition(root, bind_hardlinks)?;
            self.inputs.extend(added);
        }
        if !kind.is_runtime() {
            self.spec.compiler_result = None;
        }
        self.spec.validate()?;
        Ok(changed)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "construct and validate the complete compiler plan in one preparation transaction"
    )]
    fn prepare(
        command: crate::compiler::NativeCommand,
        cwd: &Path,
        (outputs, scratch_directories): (Vec<NativeOutput>, Vec<PathBuf>),
        transformer: dist::PathTransformer,
        packagers: NativePackaging,
        identity: (ContentId, &ContentId),
        (toolchain_digests, native): (&SourceDigestCache, Option<&NativePreparation>),
    ) -> Result<Self> {
        let coordinates =
            capture_coordinates(native.map(|native| native.client.as_ref()), &transformer)?;
        let registry = native
            .map(|native| native.registry_layer(&transformer))
            .transpose()?
            .flatten();
        let runtime_immutable_roots = registry
            .as_ref()
            .and_then(|(_, layer)| layer.destination.as_ref())
            .map(|path| BuildPath::new([b"/".as_slice(), path.as_bytes()].concat()))
            .transpose()?
            .into_iter()
            .collect();
        let source_coordinates = transformer.fork_layout().into_layout();
        let mut layout = pkg::CompilerInputs::new(transformer);
        layout.directory(cwd)?;
        let PreparedOutputLayout {
            paths,
            destinations,
            private_roots,
            mut scratch,
        } = prepare_output_layout(outputs, &scratch_directories, &mut layout, cwd)?;
        let observes_runtime = packagers.observes_runtime();
        let (inputs, toolchain) = packagers.discover_inputs()?;
        let gnu_driver_arguments = toolchain.gnu_driver_arguments();
        let compiler_result = toolchain.compiler_result(identity.1);
        let unkeyed_environment = toolchain
            .source_clock_is_unkeyed()
            .then(|| b"SOURCE_DATE_EPOCH".to_vec())
            .into_iter()
            .collect();
        let rust_argument_offset = toolchain.is_rust().then_some(0);
        let normalized_environment = !toolchain.preserves_environment();
        let mut command = command.into_spec()?;
        let pkg::NativeInputPlan {
            mapping: mapped,
            codegen_only,
            link_metadata,
            link_archives,
            source_prefix_maps,
            compiler_projected_dirs,
        } = inputs;
        let inputs = match native {
            Some(native) => native.prepare_mapping(mapped)?,
            None => mapped.prepare()?,
        };
        let toolchain = prepare_toolchain(
            toolchain,
            toolchain_digests,
            native,
            &mut command,
            inputs.manifest(),
        )?;
        runtime_dependencies::configure_temp(
            &mut command,
            observes_runtime,
            normalized_environment,
            rust_argument_offset.is_some(),
        );
        let PreparedExecutionLayout {
            inputs,
            root,
            runtime_namespace,
            mounts,
        } = prepare_execution_layout(
            layout,
            &mut scratch,
            (&paths, &private_roots),
            &command,
            observes_runtime,
            (
                toolchain.tree,
                toolchain.installed,
                toolchain.environment.as_deref(),
            ),
            (
                &source_coordinates,
                &toolchain.coordinates,
                inputs,
                registry,
            ),
        )?;
        let compiler_result = prepare_compiler_identity(
            compiler_result,
            source_prefix_maps,
            identity.1,
            inputs[1].manifest(),
            toolchain.additional_identity,
        )?;
        let spec = ExecutionSpec {
            unkeyed_environment,
            late_link: None,
            runtime_dependencies: runtime_dependencies::policy(observes_runtime),
            rust_argument_offset,

            early_outputs: std::collections::BTreeSet::new(),
            compiler_result,
            working_inputs: BTreeSet::new(),
            working_producer: None,
            scratch,
            platform: identity.0,
            root,
            mounts,
            command,
            outputs: paths,
        };
        spec.validate()?;
        Ok(Self {
            environment: toolchain.environment,
            runtime_namespace,
            live_link_inputs: None,
            live_link_source: None,
            runtime_coordinates: vec![source_coordinates, toolchain.coordinates],
            runtime_link_required: BTreeSet::new(),
            runtime_link_contexts: Vec::new(),
            runtime_closure_audit: runtime_dependencies::ClosureAudit::default(),
            live_companions: BTreeMap::new(),
            seen_live_companions: BTreeMap::new(),
            retained_runtime: None,
            runtime_bootstrap: toolchain.runtime_bootstrap,
            #[cfg(all(
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            probe_bootstrap: None,
            runtime_private_outputs: BTreeSet::new(),
            runtime_projected_dirs: compiler_projected_dirs,
            runtime_private_roots: private_roots,
            runtime_immutable_roots,
            graph_owned_search_dirs: native.is_some_and(|native| native.planned().is_some()),
            spec,
            inputs,
            destinations,
            codegen_only,
            link_metadata,
            link_archives,
            archive_projections: BTreeMap::new(),
            coordinates,
            codegen_provenance: false,
            gnu_driver_arguments,
            relocate_split_dwarf: false,
            gcov_delivery: None,
        })
    }
}

struct PreparedExecutionLayout {
    inputs: Vec<PreparedTree>,
    root: crate::build_runtime::ExecutionRoot,
    runtime_namespace: Option<CachedRuntimeNamespace>,
    mounts: BTreeMap<BuildPath, crate::build_runtime::TreeId>,
}

fn image_mount_exclusions(
    scratch: &BTreeSet<BuildPath>,
    outputs: &BTreeMap<String, OutputSpec>,
    coordinates: [&dist::PathLayout; 2],
) -> Result<BTreeSet<BuildPath>> {
    let mut excluded = scratch.clone();
    for output in outputs.values() {
        excluded.insert(output.path.clone());
        if !output.kind.is_tree() {
            let bytes = output.path.as_bytes();
            let parent = bytes
                .iter()
                .rposition(|byte| *byte == b'/')
                .context("output has no parent")?;
            excluded.insert(BuildPath::new(bytes[..parent.max(1)].to_vec())?);
        }
    }
    for path in coordinates
        .into_iter()
        .flat_map(dist::PathLayout::runtime_relocated_destinations)
    {
        excluded.insert(BuildPath::new(path.as_bytes().to_vec())?);
    }
    Ok(excluded)
}

fn prepare_execution_layout(
    layout: pkg::CompilerInputs,
    scratch: &mut BTreeSet<BuildPath>,
    outputs: (&BTreeMap<String, OutputSpec>, &BTreeSet<BuildPath>),
    command: &crate::build_runtime::CommandSpec,
    observes_runtime: bool,
    (toolchain, installed, environment): (
        PreparedTree,
        Vec<PreparedTree>,
        Option<&crate::server::shared::installations::PreparedEnvironment>,
    ),
    (source_coordinates, toolchain_coordinates, inputs, registry): (
        &dist::PathLayout,
        &dist::PathLayout,
        PreparedTree,
        Option<(PreparedTree, TreeLayer)>,
    ),
) -> Result<PreparedExecutionLayout> {
    let (paths, private_roots) = outputs;
    let mut layout = layout.into_native_mapping()?;
    if observes_runtime && runtime_dependencies::private_temp(command) {
        runtime_dependencies::declare_temp(
            &mut layout,
            scratch,
            &std::iter::once(&toolchain)
                .chain(&installed)
                .chain(std::iter::once(&inputs))
                .map(PreparedTree::manifest)
                .collect::<Vec<_>>(),
            environment,
            paths,
        )?;
    }
    let layout = layout.prepare()?;
    let directories = crate::build_runtime::TreeMetadata::COMPILER_DIRECTORY;
    // Keep independently verified installation trees as actual CAS layers.
    // Index 1 remains the source tree used by the link projection.
    let mut inputs = vec![toolchain, inputs, layout];
    inputs.extend(installed);
    if !private_roots.is_empty() {
        let mut private = MappedTree::new(directories);
        for root in private_roots {
            let relative = TreePath::new(root.as_bytes()[1..].to_vec())?;
            ensure!(
                inputs
                    .iter()
                    .all(|tree| !tree.manifest().contains_path_or_descendant(&relative))
                    && environment.is_none_or(|image| image.entry(relative.as_bytes()).is_none()),
                "private compiler output directory overlaps an admitted input"
            );
            private.add_directory(relative)?;
            scratch.insert(root.clone());
        }
        inputs.push(private.prepare()?);
    }
    let (mut recipe, mounts) = if let Some(image) = environment {
        let mut excluded =
            image_mount_exclusions(scratch, paths, [source_coordinates, toolchain_coordinates])?;
        if let Some((_, layer)) = &registry
            && let Some(destination) = &layer.destination
        {
            excluded.insert(BuildPath::new([b"/", destination.as_bytes()].concat())?);
        }
        let (layers, mounts) = image.apply(&mut inputs, &excluded)?;
        (
            TreeRecipe {
                directories,
                layers,
                hardlinks: BTreeSet::new(),
            },
            mounts,
        )
    } else {
        (
            TreeRecipe::union(directories, inputs.iter().map(PreparedTree::id)),
            BTreeMap::new(),
        )
    };
    if let Some((tree, layer)) = registry {
        recipe.layers.push(layer);
        inputs.push(tree);
    }
    if observes_runtime {
        recipe.capture_hardlinks(&inputs)?;
    }
    let prepared_namespace = PreparedComposition::new(recipe, &inputs)?.finish_namespace()?;
    let root = prepared_namespace.root().clone();
    let runtime_namespace = if observes_runtime {
        Some(CachedRuntimeNamespace {
            namespace: Arc::new(RuntimeNamespace::new(prepared_namespace)?),
            hardlinks_bound: true,
        })
    } else {
        None
    };
    Ok(PreparedExecutionLayout {
        inputs,
        root,
        runtime_namespace,
        mounts,
    })
}

fn capture_coordinates(
    native: Option<&NativeCompilerClient>,
    transformer: &dist::PathTransformer,
) -> Result<crate::build_runtime::provenance::CoordinateMappings> {
    if native.is_some_and(|client| client.provenance_directory.is_some()) {
        provenance_capture::coordinates(transformer)
    } else {
        Ok(BTreeMap::new())
    }
}

struct PreparedOutputLayout {
    paths: BTreeMap<String, OutputSpec>,
    destinations: BTreeMap<String, PathBuf>,
    private_roots: BTreeSet<BuildPath>,
    scratch: BTreeSet<BuildPath>,
}

fn prepare_output_layout(
    outputs: Vec<NativeOutput>,
    scratch_directories: &[PathBuf],
    layout: &mut pkg::CompilerInputs,
    cwd: &Path,
) -> Result<PreparedOutputLayout> {
    let scratch = scratch_directories
        .iter()
        .map(|path| BuildPath::new(layout.directory(path)?.into_bytes()))
        .collect::<Result<BTreeSet<_>>>()?;
    let mut paths = BTreeMap::new();
    let mut destinations = BTreeMap::new();
    let mut private_roots = BTreeSet::new();
    for output in outputs {
        private_roots.extend(output.private_directory.iter().cloned());
        let path = output.remote_path(layout, cwd)?;
        ensure!(
            paths
                .insert(
                    output.name.clone(),
                    OutputSpec {
                        path,
                        required: output.required,
                        kind: output.kind,
                    }
                )
                .is_none(),
            "duplicate native output key"
        );
        if output.destination != Path::new("/dev/null") {
            destinations.insert(output.name, output.destination);
        }
    }
    Ok(PreparedOutputLayout {
        paths,
        destinations,
        private_roots,
        scratch,
    })
}

/// Strip dependency-file delivery switches before executing an original
/// source snapshot. The caller already produced its physical depfile.
pub(super) fn source_preprocessor_arguments(
    arguments: &[std::ffi::OsString],
    cwd: &Path,
    gcc: bool,
) -> Result<Vec<std::ffi::OsString>> {
    Ok(link_inputs::compile::strip_dependency_arguments(arguments, cwd, gcc)?.0)
}

pub(super) mod direct_link;
/// Split a Rust action without changing its logical cwd, argument ordering,
/// target, or environment. The private delivery directories are independent
/// of all of those key fields.
mod link_capture;
mod link_inputs;
mod link_projection;

struct NativeLink {
    inputs: Arc<link_inputs::LinkInputs>,
    workspace: super::rust_link::NativeLinkWorkspace,
    layout: super::rust_link::NativeLinkLayout,
    expected: Vec<FileObjectSource>,
    private_outputs: BTreeSet<BuildPath>,
    physical_cwd: PathBuf,
    _scratch: tempfile::TempDir,
}

enum RustLinkExecution {
    Split(Box<NativeLink>),
    Whole(Arc<link_inputs::LinkInputs>),
}

fn rust_link_inputs(
    layout: &super::rust_link::NativeLinkLayout,
    remote: &crate::compiler::NativeCommand,
    transformer: &dist::PathTransformer,
    cwd: &Path,
    aliases: &crate::config::CompilerAliases,
) -> Result<Arc<link_inputs::LinkInputs>> {
    let mut inputs = link_inputs::LinkInputs::new(
        transformer.to_local(&remote.executable)?,
        cwd.to_owned(),
        layout.environment.clone(),
        transformer,
    );
    let arguments = remote
        .arguments
        .iter()
        .map(std::ffi::OsString::from)
        .collect::<Vec<_>>();
    inputs.prepare_rust_target(
        &arguments,
        layout.external_linkers,
        aliases,
        layout.builtin_target.as_ref(),
    )?;
    Ok(Arc::new(inputs))
}

impl NativeLink {
    fn prepare(
        layout: super::rust_link::NativeLinkLayout,
        remote: &mut crate::compiler::NativeCommand,
        transformer: &dist::PathTransformer,
        expected: Vec<FileObjectSource>,
        physical_cwd: PathBuf,
        aliases: &crate::config::CompilerAliases,
    ) -> Result<Self> {
        use super::rust_link::{NativeLinkWorkspace, RustLinkStages};

        let args: Vec<std::ffi::OsString> = remote
            .arguments
            .iter()
            .map(std::ffi::OsString::from)
            .collect();
        let logical_cwd = PathBuf::from(&remote.cwd);
        let inputs = rust_link_inputs(&layout, remote, transformer, &physical_cwd, aliases)?;
        let stages = RustLinkStages::from_expanded(args, &logical_cwd, |cwd, path| {
            let logical = cwd.join(path);
            let physical = transformer
                .to_local(logical.to_str().context("non-UTF8 logical output root")?)?
                .canonicalize()?;
            Ok(PathBuf::from(
                transformer
                    .logical_absolute_path(&physical)
                    .context("output path has no native mapping")?,
            ))
        })?;
        let scratch = tempfile::Builder::new()
            .prefix("sccache-native-link-")
            .tempdir()?;
        let workspace = NativeLinkWorkspace::new(stages, scratch.path(), |root| {
            transformer.to_local(root.to_str().context("non-UTF8 output root")?)
        })?;
        remote.arguments = workspace
            .codegen_arguments()
            .into_iter()
            .map(|arg| {
                arg.into_string()
                    .map_err(|_| anyhow::anyhow!("non-UTF8 native argument"))
            })
            .collect::<Result<_>>()?;
        let private_outputs = expected
            .iter()
            .map(|output| physical_cwd.join(&output.path))
            .chain(layout.dep_info.iter().cloned())
            .map(|path| {
                let parent = path
                    .parent()
                    .context("missing output parent")?
                    .canonicalize()?;
                let name = path.file_name().context("missing output name")?;
                let logical = transformer
                    .logical_absolute_path(&parent.join(name))
                    .context("missing split-stage output coordinate")?;
                BuildPath::new(logical.into_bytes())
            })
            .collect::<Result<BTreeSet<_>>>()?;
        Ok(Self {
            inputs,
            workspace,
            layout,
            expected,
            private_outputs,
            physical_cwd,
            _scratch: scratch,
        })
    }

    fn outputs(&self) -> Vec<NativeOutput> {
        self.workspace
            .outputs()
            .enumerate()
            .map(|(index, (_, physical, destination))| {
                NativeOutput::generated(
                    format!("codegen-{index}"),
                    physical.to_owned(),
                    destination.to_owned(),
                )
            })
            .collect()
    }

    /// Reuse codegen's immutable inputs and add leased generated files at
    /// their exact logical locations. No codegen bytes travel via the caller.
    fn plan(
        &self,
        base: &CompilerPlan,
        generated: &ResultManifest,
        producer: crate::build_runtime::ActionKey,
        provider: &ReferenceBlobProvider,
    ) -> Result<(CompilerPlan, PathBuf)> {
        base.spec.validate_result(generated, None)?;
        let mut plan = base.clone();
        plan.remove_stdin();
        let mut recipe = plan.spec.root.recipe.clone();
        let mut artifact = None;
        for (index, (logical, _, _)) in self.workspace.outputs().enumerate() {
            let name = format!("codegen-{index}");
            let Artifact::GeneratedTree(tree) = generated
                .outputs
                .get(&name)
                .context("missing codegen tree")?
            else {
                anyhow::bail!("unexpected codegen result kind");
            };
            for (relative, entry) in &tree.entries {
                let path = logical.join(std::ffi::OsStr::from_bytes(relative.as_bytes()));
                if path.starts_with(self.workspace.codegen_directory())
                    && path.extension().is_some_and(|ext| ext == "rlink")
                {
                    ensure!(
                        matches!(entry, TreeEntry::File { .. }),
                        "invalid .rlink artifact type"
                    );
                    ensure!(
                        artifact.replace(path).is_none(),
                        "multiple .rlink artifacts"
                    );
                }
            }
            let prepared = PreparedTree::from_references(tree.clone(), provider)?;
            let destination =
                TreePath::new(logical.strip_prefix("/")?.as_os_str().as_bytes().to_vec())?;
            recipe.layers.push(TreeLayer {
                kind: crate::build_runtime::TreeLayerKind::Immutable,
                tree: prepared.id(),
                source: None,
                destination: Some(destination.clone()),
            });
            plan.spec.working_inputs.insert(destination);
            plan.inputs.push(prepared);
        }
        let artifact = artifact.context("missing .rlink artifact")?;
        plan.install_composition(PreparedComposition::new(recipe, &plan.inputs)?, false)?;
        // Linking uses the exact action contract, including all link arguments,
        // external dependencies, and generated codegen content.
        plan.spec.compiler_result = None;
        plan.spec.working_producer = Some(producer);
        plan.spec.runtime_dependencies = runtime_dependencies::policy(true);
        // Link-only execution can invoke arbitrary external code; the
        // compiler-selected crate search projection applies to codegen only.
        if !plan.graph_owned_search_dirs {
            plan.runtime_projected_dirs.clear();
        }
        plan.spec.command.arguments = self
            .workspace
            .link_arguments(&artifact)
            .into_iter()
            .map(|arg| arg.as_os_str().as_bytes().to_vec())
            .collect();
        self.inputs.configure_link_search(&mut plan.spec.command)?;
        plan.spec.validate()?;
        Ok((plan, artifact))
    }

    // Named companions within a generated tree are independently verified
    // and delivered to sibling files, then rejoined only in private staging.
    fn stage_companions(plan: &CompilerPlan) -> Vec<(PathBuf, PathBuf, PathBuf)> {
        let mut staged = Vec::new();
        for (tree_name, tree) in &plan.spec.outputs {
            if tree.kind != OutputKind::GeneratedTree {
                continue;
            }
            let Some(root) = plan.destinations.get(tree_name) else {
                continue;
            };
            for (name, output) in &plan.spec.outputs {
                if let Some(relative) = tree.generated_file_child(output)
                    && let Some(source) = plan.destinations.get(name)
                {
                    staged.push((
                        source.clone(),
                        root.clone(),
                        PathBuf::from(std::ffi::OsStr::from_bytes(relative)),
                    ));
                }
            }
        }
        staged
    }

    fn join_companions(staged: Vec<(PathBuf, PathBuf, PathBuf)>) -> Result<()> {
        for (source, root, relative) in staged {
            match std::fs::symlink_metadata(&source) {
                Ok(metadata) => ensure!(metadata.is_file(), "invalid staged linker companion"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            }
            let mut destination = root;
            let mut components = relative.components().peekable();
            while let Some(component) = components.next() {
                destination.push(component);
                if components.peek().is_some() {
                    match std::fs::symlink_metadata(&destination) {
                        Ok(metadata) => {
                            ensure!(metadata.is_dir(), "invalid staged companion parent");
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            std::fs::create_dir(&destination)?;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            ensure!(!destination.exists(), "duplicate staged linker companion");
            std::fs::rename(source, destination)?;
        }
        Ok(())
    }

    fn worker_dep_info(
        &self,
        generated: &ResultManifest,
        provider: &ReferenceBlobProvider,
        path: &Path,
    ) -> Result<String> {
        use std::io::Read;
        for (index, (_, physical, _)) in self.workspace.outputs().enumerate() {
            let Ok(relative) = path.strip_prefix(physical) else {
                continue;
            };
            let Artifact::GeneratedTree(tree) = generated
                .outputs
                .get(&format!("codegen-{index}"))
                .context("missing codegen tree")?
            else {
                anyhow::bail!("unexpected codegen result kind");
            };
            let relative = TreePath::new(relative.as_os_str().as_bytes().to_vec())?;
            let Some(TreeEntry::File { blob, .. }) = tree.entries.get(&relative) else {
                anyhow::bail!("missing worker dependency file");
            };
            let mut data = Vec::new();
            provider
                .open(*blob)?
                .take(blob.size + 1)
                .read_to_end(&mut data)?;
            ensure!(
                data.len() as u64 == blob.size && ContentId::of(&data) == blob.id,
                "invalid worker dependency file"
            );
            return Ok(String::from_utf8(data)?);
        }
        anyhow::bail!("dependency file outside declared codegen roots")
    }

    fn publish(&self, artifact: &Path) -> Result<()> {
        self.workspace.publish(
            artifact,
            &self.expected,
            &self.physical_cwd,
            self.layout.dep_info.as_deref(),
        )
    }
}

fn prepare_relocatable_outputs(
    remote: &mut crate::compiler::NativeCommand,
    cwd: &Path,
    expected: Vec<FileObjectSource>,
    split_dwarf: bool,
) -> Result<Vec<NativeOutput>> {
    ensure!(
        expected.len() == if split_dwarf { 2 } else { 1 },
        "invalid relocatable output count"
    );
    let primary = expected
        .iter()
        .find(|output| !output.optional && matches!(output.key.as_str(), "obj" | "link-0"))
        .context("invalid relocatable primary output")?;
    let primary_path = match primary.key.as_str() {
        "obj" => "/out/object.o",
        "link-0" if !split_dwarf => "/out/link",
        _ => anyhow::bail!("invalid relocatable output contract"),
    };
    let mut positions = remote
        .arguments
        .iter()
        .enumerate()
        .filter(|(_, argument)| *argument == "-o");
    let (position, _) = positions
        .next()
        .context("missing native object destination")?;
    ensure!(
        positions.next().is_none(),
        "multiple native object destinations"
    );
    let destination = remote
        .arguments
        .get_mut(position + 1)
        .context("missing -o operand")?;
    // The toolchain already declares /out. The actual command and
    // output contract share this path, independent of delivery.
    *destination = primary_path.into();
    expected
        .into_iter()
        .map(|output| {
            let path = match output.key.as_str() {
                "obj" | "link-0" => primary_path.as_bytes(),
                "dwo" if split_dwarf => b"/out/object.dwo".as_slice(),
                _ => anyhow::bail!("unexpected relocatable output"),
            };
            let mut output = NativeOutput::file(cwd, output);
            output.remote = Some(BuildPath::new(path.to_vec())?);
            Ok(output)
        })
        .collect::<Result<Vec<_>>>()
}

fn prepare_dispatch(
    compilation: Box<dyn Compilation>,
    remote: &mut crate::compiler::NativeCommand,
    transformer: dist::PathTransformer,
    cwd: &Path,
    split: &mut Option<RustLinkExecution>,
    aliases: &crate::config::CompilerAliases,
) -> Result<(Vec<NativeOutput>, dist::PathTransformer, NativePackaging)> {
    remote.validate_observed_environment(&compilation.dist_environment_dependencies())?;
    let expected = compilation
        .outputs()
        .filter(|output| output.key != "d")
        .collect::<Vec<_>>();
    let generated_directories = compilation.native_generated_file_directories();
    let append_files = compilation.native_append_files();
    let create_parent_files = compilation.native_create_parent_files();
    let rust_link = compilation.native_link_layout();
    if let Some(layout) = rust_link.filter(|layout| !layout.split_codegen) {
        *split = Some(RustLinkExecution::Whole(rust_link_inputs(
            layout,
            remote,
            &transformer,
            cwd,
            aliases,
        )?));
    }
    let mut outputs = if let Some(layout) = rust_link.filter(|layout| layout.split_codegen) {
        let link = NativeLink::prepare(
            layout.clone(),
            remote,
            &transformer,
            expected
                .into_iter()
                .filter(|output| layout.dep_info.as_ref() != Some(&output.path))
                .collect(),
            cwd.to_owned(),
            aliases,
        )?;
        let outputs = link.outputs();
        *split = Some(RustLinkExecution::Split(Box::new(link)));
        outputs
    } else if let Some(directory) = compilation.native_private_output_directory() {
        ensure!(
            append_files.is_empty(),
            "private outputs cannot append to caller files"
        );
        expected
            .into_iter()
            .map(|output| NativeOutput::file(cwd, output).in_private_directory(directory))
            .collect::<Result<Vec<_>>>()?
    } else if compilation.native_relocatable_output()
        || compilation.native_relocatable_split_dwarf()
    {
        prepare_relocatable_outputs(
            remote,
            cwd,
            expected,
            compilation.native_relocatable_split_dwarf(),
        )?
    } else {
        let mut files = Vec::new();
        for output in expected {
            let mut output = NativeOutput::file(cwd, output);
            if append_files.contains(&output.source) {
                output.kind = OutputKind::AppendFile;
            } else if create_parent_files.contains(&output.source) {
                output.kind = OutputKind::FileWithParents;
            }
            // Exact commands keep the actual sandbox device operands. Their
            // stdout is captured by the executor, and null has no artifact.
            if output.is_stream() {
                ensure!(
                    transformer.logical_absolute_path(&output.source).as_deref()
                        == output.source.to_str(),
                    "native stream output cannot be relocated"
                );
            } else {
                files.push(output);
            }
        }
        files
    };
    for (index, source) in generated_directories.into_iter().enumerate() {
        let source = cwd.join(source).canonicalize()?;
        ensure!(
            source.is_dir(),
            "generated output parent is not a directory"
        );
        outputs.push(NativeOutput {
            name: format!("generated-files-{index}"),
            destination: source.clone(),
            source,
            remote: None,
            private_directory: None,
            required: true,
            kind: OutputKind::GeneratedFiles,
        });
    }
    if compilation.native_rust_incremental() {
        remote
            .arguments
            .insert(0, crate::build_runtime::RUST_INCREMENTAL_ARGUMENT.into());
    }
    let layout = transformer.fork_layout();
    let packagers = compilation.into_native_packaging(transformer)?;
    Ok((outputs, layout, packagers))
}

/// Configure the final execution's live linker continuation. The same
/// resolver handles split and whole linking, including receipt replay.
fn prepare_live_link(
    native: &NativePreparation,
    plan: &mut CompilerPlan,
    inputs: Arc<link_inputs::LinkInputs>,
) -> Result<()> {
    let relay = inputs.relay()?;
    if !plan.spec.working_inputs.is_empty()
        && !plan.spec.command.arguments.iter().any(|arg| {
            arg.windows(b"codegen-backend".len())
                .any(|part| part == b"codegen-backend")
        })
    {
        plan.project_link_sources(&BTreeSet::new(), relay.is_none())?;
        if relay.is_some() {
            plan.prepare_live_link_source()?;
        }
    }
    if let Some((basename, expected)) = relay {
        link_capture::configure_live(plan, &basename, expected, &native.client.toolchain_digests)?;
        plan.live_link_inputs = Some(inputs);
    }
    Ok(())
}

fn deliver_compiler_messages(
    mut output: process::Output,
    (mut discovery, success): (Vec<u8>, Vec<u8>),
) -> process::Output {
    if !discovery.is_empty() {
        discovery.append(&mut output.stderr);
        output.stderr = discovery;
    }
    if output.status.success() {
        output.stderr.extend(success);
    }
    output
}

struct PlannedDepInfo<'a> {
    plan: &'a crate::build_runtime::CompilerPlanRequest,
    path: &'a Path,
    transformer: dist::PathTransformer,
    omit_target: bool,
}

impl PlannedDepInfo<'_> {
    fn publish(&self, text: &str) -> Result<()> {
        use std::io::Write;
        let text = super::rust::relocate_planned_dep_info(
            text,
            self.plan,
            &self.transformer,
            self.omit_target,
        )?;
        sccache_atomic_file::replace(self.path, sccache_atomic_file::Durability::Atomic, |file| {
            file.write_all(text.as_bytes()).map_err(Into::into)
        })?;
        Ok(())
    }
}

async fn execute_split_link(
    native: &NativePreparation,
    plan: CompilerPlan,
    link: NativeLink,
    mode: ActionMode,
    pool: &tokio::runtime::Handle,
    reports: &mut Vec<crate::protocol::NativeCompileReport>,
    dep_info: Option<&PlannedDepInfo<'_>>,
) -> Result<NativeBuildResult> {
    use crate::protocol::{NativeCompileReport, NativeStage};
    let client = &native.client;
    let stage_start = Instant::now();
    let lease = client.stage_lease(pool).await?;
    let mut plan = plan;
    plan.runtime_private_outputs
        .extend(link.private_outputs.iter().cloned());
    let mut codegen = plan.clone();
    codegen.destinations.clear();
    codegen.codegen_provenance = true;
    let (mut generated, generated_key) = Arc::clone(client)
        .execute(
            codegen,
            Arc::clone(&native.observed),
            mode,
            BTreeSet::from([lease.token]),
            pool,
        )
        .await?;
    reports.push(crate::server::activity::native_stage(NativeCompileReport {
        key: generated_key,
        mode,
        source: generated.source,
        stage: NativeStage::Codegen,
        successful: generated.output.status.success(),
        duration: stage_start.elapsed(),
    }));
    if generated.output.status.success() {
        let manifest = generated
            .manifest
            .take()
            .context("missing successful codegen manifest")?;
        let admission = client.acquire_preparation().await?;
        crate::server::activity::phase(crate::server::activity::Phase::PlanCompile);
        let preparation = native.clone();
        let dep_path = dep_info.map(|dep| dep.path.to_owned());
        let (link, link_plan, artifact, dep_text) = admission
            .scope(super::preparation::blocking(pool, move || {
                let (mut link_plan, artifact) =
                    link.plan(&plan, &manifest, generated_key, &lease.provider)?;
                prepare_live_link(&preparation, &mut link_plan, Arc::clone(&link.inputs))?;
                let dep_text = dep_path
                    .as_ref()
                    .map(|path| link.worker_dep_info(&manifest, &lease.provider, path))
                    .transpose()?;
                Ok::<_, anyhow::Error>((link, link_plan, artifact, dep_text))
            }))
            .await??;
        drop(admission);
        let stage_start = Instant::now();
        crate::server::activity::phase(crate::server::activity::Phase::RunDistributed);
        let (mut linked, key) = Arc::clone(client)
            .execute(
                link_plan,
                Arc::clone(&native.observed),
                mode,
                BTreeSet::new(),
                pool,
            )
            .await?;
        reports.push(crate::server::activity::native_stage(NativeCompileReport {
            key,
            mode,
            source: linked.source,
            stage: NativeStage::Link,
            successful: linked.output.status.success(),
            duration: stage_start.elapsed(),
        }));
        if linked.output.status.success() {
            pool.spawn_blocking(move || link.publish(&artifact))
                .await??;
            if let Some((dep, text)) = dep_info.zip(dep_text.as_deref()) {
                dep.publish(text)?;
            }
        }
        generated.output.stdout.append(&mut linked.output.stdout);
        generated.output.stderr.append(&mut linked.output.stderr);
        linked.output.stdout = generated.output.stdout;
        linked.output.stderr = generated.output.stderr;
        Ok(linked)
    } else {
        Ok(generated)
    }
}

async fn prepare_whole_link(
    invocation: &NativePreparation,
    mut plan: CompilerPlan,
    inputs: Arc<link_inputs::LinkInputs>,
    pool: &tokio::runtime::Handle,
) -> Result<CompilerPlan> {
    inputs.configure_link_alias(&mut plan.spec.command);
    let native = invocation.clone();
    let admission = invocation.client.acquire_preparation().await?;
    plan = admission
        .scope(super::preparation::blocking(pool, move || {
            prepare_live_link(&native, &mut plan, inputs)?;
            Ok::<_, anyhow::Error>(plan)
        }))
        .await??;
    drop(admission);
    Ok(plan)
}

fn split_dwarf_replay_key(key: ContentId, cwd: &Path, replay: &dyn Compilation) -> ContentId {
    let mut digest = crate::util::CompilerKeyHasher::new();
    digest.delimiter(b"split-dwarf-exact-replay-v1");
    digest.delimiter(key.as_bytes());
    digest.delimiter(cwd.as_os_str().as_encoded_bytes());
    let mut outputs = replay.outputs().collect::<Vec<_>>();
    outputs.sort_unstable_by(|a, b| a.key.cmp(&b.key));
    for output in outputs {
        digest.delimiter(output.key.as_bytes());
        digest.delimiter(output.path.as_os_str().as_encoded_bytes());
    }
    digest.finish()
}

fn report_source_reuse(invocation: &NativePreparation) {
    let (files, bytes) = invocation.observed.catalog_reuse();
    debug!("native invocation verified installation memo: {files} files, {bytes} bytes");
    let (files, bytes) = invocation.observed.reuse();
    debug!("native invocation source memo avoided {files} reads ({bytes} logical bytes)");
}

fn record_compiler_stage(
    result: &NativeBuildResult,
    executed_key: crate::build_runtime::ActionKey,
    mode: ActionMode,
    direct_link: bool,
    stage_start: Instant,
) -> crate::protocol::NativeCompileReport {
    use crate::protocol::{NativeCompileReport, NativeStage};
    crate::server::activity::native_stage(NativeCompileReport {
        key: executed_key,
        mode,
        source: result.source,
        stage: if direct_link {
            NativeStage::Link
        } else {
            NativeStage::Compile
        },
        successful: result.output.status.success(),
        duration: stage_start.elapsed(),
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "Keep native dispatch, physical replay, and delivery in one orchestration scope"
)]
pub(super) async fn compile(
    invocation: NativePreparation,
    preparation: super::preparation::Admission,
    cwd: PathBuf,
    compilation: Box<dyn Compilation>,
    identity: (ActionMode, &ContentId),
    pool: &tokio::runtime::Handle,
    reports: &mut Vec<crate::protocol::NativeCompileReport>,
) -> Result<process::Output> {
    let client = &invocation.client;
    let physical_replay = compilation.native_exact_replay();
    let relocate_split_dwarf = compilation.native_relocatable_split_dwarf();
    let gcov_delivery = compilation.native_gcov_delivery();
    let stdin = compilation.native_stdin();
    let scratch_directories = compilation.native_scratch_directories();
    let caller_outputs = compilation.native_caller_outputs();
    let delivery = compilation.native_delivery_messages();
    let diagnostic_source = compilation.native_diagnostic_source();
    let (mode, &key) = identity;
    crate::server::activity::phase(crate::server::activity::Phase::PlanCompile);
    let mut transformer = dist::PathTransformer::new();
    let mut remote = compilation.generate_native_command(&mut transformer)?;
    let dep_info = invocation.planned().and_then(|plan| {
        plan.dep_info.as_ref().map(|path| PlannedDepInfo {
            plan,
            path: path.as_path(),
            transformer: transformer.fork_layout(),
            omit_target: compilation.native_omit_dep_info_target(),
        })
    });
    let native = invocation.clone();
    let directory = cwd.clone();
    let early_metadata = !delivery.1.is_empty()
        || invocation
            .planned()
            .is_some_and(|plan| !plan.early_outputs.is_empty());
    let (mut plan, split, stdout_artifact, direct_link) = preparation
        .scope(super::preparation::blocking(pool, move || {
            let mut split = None;
            let (mut outputs, layout, packagers) = prepare_dispatch(
                compilation,
                &mut remote,
                transformer,
                &directory,
                &mut split,
                &native.client.aliases,
            )?;
            let direct_link =
                packagers.is_direct_link() || matches!(split, Some(RustLinkExecution::Whole(_)));
            let stdout_artifact = StdoutArtifact::prepare(&mut outputs)?;
            let mut plan = CompilerPlan::prepare(
                remote,
                &directory,
                (outputs, scratch_directories),
                layout,
                packagers,
                (native.client.policy.platform, &key),
                (&native.client.toolchain_digests, Some(&native)),
            )?;
            plan.declare_caller_outputs(&directory, caller_outputs)?;
            plan.relocate_split_dwarf = relocate_split_dwarf;
            plan.gcov_delivery = gcov_delivery;
            // A prefix receipt cannot rule out a later literal-coordinate
            // conflict. Publish only after the final layout is known.
            let can_replan = plan.spec.rust_argument_offset.is_some()
                && plan.spec.runtime_dependencies.observes()
                && plan
                    .runtime_coordinates
                    .iter()
                    .any(dist::PathLayout::has_replannable_roots);
            plan.configure_delivery(
                stdin.as_deref(),
                early_metadata && split.is_none() && !can_replan,
            )?;
            Ok::<_, anyhow::Error>((plan, split, stdout_artifact, direct_link))
        }))
        .await??;
    drop(preparation);
    crate::server::activity::phase(crate::server::activity::Phase::RunDistributed);
    let mut result = if let Some(RustLinkExecution::Split(link)) = split {
        Box::pin(execute_split_link(
            &invocation,
            plan,
            *link,
            mode,
            pool,
            reports,
            dep_info.as_ref(),
        ))
        .await?
    } else {
        if let Some(RustLinkExecution::Whole(inputs)) = split {
            plan = prepare_whole_link(&invocation, plan, inputs, pool).await?;
        }
        let stage_start = Instant::now();
        let result = Arc::clone(client)
            .execute(
                plan,
                Arc::clone(&invocation.observed),
                mode,
                BTreeSet::new(),
                pool,
            )
            .await;
        // Preserve completed stages even when their delivered result needs a
        // physical replay. The successful compiler work already happened.
        if let Ok((result, executed_key)) = &result {
            reports.push(record_compiler_stage(
                result,
                *executed_key,
                mode,
                direct_link,
                stage_start,
            ));
        }
        // Compiler streams and their path spellings are result data, not
        // reasons to execute again. Retry only an actual relocation failure
        // or a failed speculative argument substitution.
        if let Some((replay, original_key)) = physical_replay
            && match &result {
                Ok((result, _)) => original_key.is_some() && !result.output.status.success(),
                Err(error) => error.is::<super::artifact_relocation::RelocationFailure>(),
            }
        {
            let key = original_key.unwrap_or_else(|| {
                if relocate_split_dwarf {
                    split_dwarf_replay_key(key, &cwd, replay.as_ref())
                } else {
                    key
                }
            });
            let admission = client.acquire_preparation().await?;
            return Box::pin(compile(
                invocation,
                admission,
                cwd,
                replay,
                (mode, &key),
                pool,
                reports,
            ))
            .await;
        }
        let result = result?.0;
        if result.output.status.success()
            && let Some(dep) = &dep_info
        {
            dep.publish(&std::fs::read_to_string(dep.path)?)?;
        }
        result
    };
    report_source_reuse(&invocation);
    if let Some(artifact) = stdout_artifact {
        artifact.deliver(&mut result.output, pool).await?;
    }
    let mut output = deliver_compiler_messages(result.output, delivery);
    if let Some((logical, original)) = diagnostic_source {
        output.stderr =
            super::static_probe::restore_diagnostics(output.stderr, &logical, &original);
    }
    Ok(output)
}

#[cfg(all(test, feature = "native-store"))]
mod tests {
    use super::*;
    use crate::{
        build_runtime::{ExecutionPolicy, NativeStore, execute},
        compiler::{CompilerArguments, GenerateHashKeyContext, get_compiler_info},
        config::Config,
        jobserver::Client,
        mock_command::{CommandCreatorSync, ProcessCommandCreator},
        session::CompilationSession,
    };
    use std::{ffi::OsString, io::Read};

    fn config() -> Result<Config> {
        let endpoint = HTTPUrl::from_url(url::Url::parse("http://127.0.0.1:1/")?);
        let mut config = Config::default();
        config.dist.scheduler_url = Some(endpoint.clone());
        config.dist.native = Some(NativeClientConfig {
            endpoint,
            platform_contract: "test".into(),
            request_timeout_secs: 1,
            build_timeout_secs: 60,
            renewal_interval_secs: 1,
            scheduler_recovery_state: None,
            max_metadata_bytes: 64 * 1024 * 1024,
            max_result_bytes: 64 * 1024 * 1024,
        });
        Ok(config)
    }

    fn test_preparation(config: &Config) -> Result<NativePreparation> {
        Ok(NativePreparation::new(Arc::new(NativeCompilerClient::new(
            config
                .dist
                .native
                .clone()
                .context("missing native fixture configuration")?,
            config.dist.scheduler_url.clone(),
            &[],
            config.compiler_aliases.clone(),
        ))))
    }

    #[test]
    fn split_link_preparation_reuses_verified_input_observations() -> Result<()> {
        use crate::build_runtime::{MappedMetadata, TreeMetadata};
        let temp = tempfile::tempdir()?;
        let path = temp.path().canonicalize()?.join("archive.rlib");
        std::fs::write(&path, b"archive contents")?;
        std::thread::sleep(Duration::from_secs(3));
        let preparation = test_preparation(&config()?)?;
        let map = || {
            let metadata = TreeMetadata::COMPILER_DIRECTORY;
            let mut mapping = MappedTree::new(metadata);
            mapping.add_file(
                TreePath::new(b"archive.rlib".to_vec())?,
                path.clone(),
                MappedMetadata::Normalize(metadata.modified),
            )?;
            Ok::<_, anyhow::Error>(mapping)
        };
        let codegen = preparation.prepare_mapping(map()?)?;
        let link_preparation = preparation.clone();
        let mapping = map()?;
        let link = std::thread::spawn(move || link_preparation.prepare_mapping(mapping))
            .join()
            .map_err(|_| anyhow::anyhow!("link preparation thread failed"))??;
        assert_eq!(codegen.id(), link.id());
        assert_eq!(preparation.observed.reuse(), (1, 16));
        let separate = NativePreparation::new(Arc::clone(&preparation.client));
        assert_eq!(separate.prepare_mapping(map()?)?.id(), codegen.id());
        assert_eq!(separate.observed.reuse(), (0, 0));
        std::fs::write(&path, b"changed contents")?;
        assert_ne!(preparation.prepare_mapping(map()?)?.id(), codegen.id());
        assert_eq!(preparation.observed.reuse(), (1, 16));
        Ok(())
    }

    fn hash_test_invocation(
        rt: &tokio::runtime::Runtime,
        creator: &ProcessCommandCreator,
        executable: &Path,
        cwd: &Path,
        args: &[OsString],
        environment: &[(OsString, OsString)],
        config: &Config,
    ) -> Result<super::super::HashResult> {
        let pool = rt.handle();
        let session = CompilationSession::from_config(config)?;
        let (compiler, _) = rt.block_on(get_compiler_info(
            creator.clone(),
            executable,
            cwd,
            args,
            environment,
            pool,
            crate::compiler::CompilerDiscovery::default(),
        ))?;
        let CompilerArguments::Ok(mut hasher) = compiler.parse_arguments(args, cwd, environment)
        else {
            anyhow::bail!("real compiler arguments are not cacheable");
        };
        rt.block_on(hasher.generate_hash_key(GenerateHashKeyContext {
            intent: super::super::DiscoveryIntent::Native(test_preparation(config)?),
            creator,
            cwd: cwd.to_owned(),
            env_vars: environment.to_vec(),
            pool,
            session,
        }))
    }

    fn execute_fixture_plan(
        plan: &CompilerPlan,
        store: &NativeStore,
        scratch: &Path,
    ) -> Result<crate::build_runtime::CapturedExecution> {
        Ok(execute_fixture_plan_with_key(plan, store, scratch)?.0)
    }

    fn execute_fixture_plan_with_key(
        plan: &CompilerPlan,
        store: &NativeStore,
        scratch: &Path,
    ) -> Result<(
        crate::build_runtime::CapturedExecution,
        crate::build_runtime::ActionKey,
    )> {
        let policy = ExecutionPolicy {
            platform: plan.spec.platform,
            bubblewrap: "/usr/bin/bwrap".into(),
            scratch: scratch.to_owned(),
            timeout: Duration::from_secs(60),
            max_result_bytes: 64 * 1024 * 1024,
            compiler_cgroup: None,
        };
        let (result, key) = if plan.spec.runtime_dependencies.observes() {
            let (result, verified, _) = execute_observed_fixture(plan, store, &policy)?;
            (
                result,
                verified
                    .spec
                    .action_request()?
                    .action_fingerprint()?
                    .key()?,
            )
        } else {
            let leases = plan
                .inputs
                .iter()
                .map(|tree| tree.import(store).map(Arc::new))
                .collect::<Result<Vec<_>>>()?;
            (
                execute(
                    &plan.spec,
                    store,
                    &policy,
                    &leases,
                    None,
                    || Ok(()),
                    crate::build_runtime::ExecutionObserver {
                        phase: |_| {},
                        early: None,
                    },
                )?,
                plan.spec.action_request()?.action_fingerprint()?.key()?,
            )
        };
        if !result.status().success() {
            let mut stderr = Vec::new();
            if let Some(blob) = result.diagnostics().1 {
                result.open_blob(blob.id)?.read_to_end(&mut stderr)?;
            }
            anyhow::bail!(
                "isolated compiler stage failed: {}",
                String::from_utf8_lossy(&stderr)
            );
        }
        let manifest = result
            .successful_result()
            .context("missing successful fixture result")?;
        plan.spec.validate_result(manifest, None)?;
        Ok((result, key))
    }

    fn fixture_live_link(
        current: &CompilerPlan,
        next: &mut CompilerPlan,
        native: &NativePreparation,
        request: &crate::build_runtime::wire::LinkRequest,
        execution: &crate::build_runtime::LinkExecution<'_>,
        checkpoint: &mut crate::build_runtime::Checkpoint<'_>,
        requests: &mut Vec<crate::build_runtime::wire::DependencyRequest>,
    ) -> Result<crate::build_runtime::LinkReply> {
        use crate::build_runtime::{
            LinkExit, LinkReply,
            wire::{DependencyDecision, DependencyRequest, LinkResponse},
        };
        let scope = Arc::new(link_capture::LinkProbeScope::new(next)?);
        let mut pending = None;
        requests.push(DependencyRequest::Link(Box::new(request.clone())));
        let invocation = request.invocation_id()?;
        let mut decision =
            next.resolve_live_link_round(native, request.clone(), scope, &mut pending)?;
        let command = loop {
            match decision {
                DependencyDecision::Link(command) => break command,
                DependencyDecision::LinkSnapshot(probes) => {
                    let response = LinkResponse {
                        invocation,
                        snapshots: execution.snapshot_link_paths(&probes, checkpoint)?,
                    };
                    requests.push(DependencyRequest::LinkResponse(Box::new(response.clone())));
                    let (mut request, expected, scope) =
                        pending.take().context("missing fixture pending probes")?;
                    ensure!(
                        response.answers(&expected),
                        "fixture response does not match pending probes"
                    );
                    request.append_response(response)?;
                    decision =
                        next.resolve_live_link_round(native, request, scope, &mut pending)?;
                }
                _ => anyhow::bail!("unexpected fixture linker decision"),
            }
        };
        if next.spec.root.id != current.spec.root.id
            || next.live_companions != current.live_companions
        {
            return Ok(LinkReply {
                status: LinkExit::Restart,
                stdout: Vec::new(),
                stderr: Vec::new(),
            });
        }
        execution.run(&command, checkpoint)
    }

    fn verify_fixture_replay_identity(
        replayed: &CompilerPlan,
        executed: &CompilerPlan,
    ) -> Result<()> {
        let actual = replayed.spec.action_request()?.action_fingerprint()?;
        let expected = executed.spec.action_request()?.action_fingerprint()?;
        if actual != expected {
            let actual_root = replayed
                .spec
                .root
                .recipe
                .compose_prepared(&replayed.inputs)?;
            let expected_root = executed
                .spec
                .root
                .recipe
                .compose_prepared(&executed.inputs)?;
            let paths = actual_root
                .entries
                .keys()
                .chain(expected_root.entries.keys())
                .collect::<BTreeSet<_>>();
            for path in paths
                .into_iter()
                .filter(|path| actual_root.entries.get(*path) != expected_root.entries.get(*path))
                .take(32)
            {
                eprintln!(
                    "replay namespace difference {path:?}: replay={:?} executed={:?}",
                    actual_root.entries.get(path),
                    expected_root.entries.get(path)
                );
            }
            eprintln!(
                "replay archive roles: {:?}; executed archive roles: {:?}",
                replayed.archive_projections, executed.archive_projections
            );
            eprintln!(
                "replay link context: {:?}; executed link context: {:?}",
                replayed.runtime_link_contexts, executed.runtime_link_contexts
            );
        }
        assert_eq!(actual, expected);
        assert_eq!(replayed.spec.outputs, executed.spec.outputs);
        Ok(())
    }

    fn verify_fixture_link_replay(
        plan: &CompilerPlan,
        next: &CompilerPlan,
        native: &NativePreparation,
        replay: &crate::build_runtime::wire::RuntimeReplay,
    ) -> Result<()> {
        use crate::build_runtime::wire::DependencyDecision;
        let mut replayed = plan.clone();
        let DependencyDecision::Verified { evidence, .. } =
            replayed.replay_runtime(Some(native), replay)?
        else {
            anyhow::bail!("live link receipt did not verify against the original plan");
        };
        replayed.spec.resolve_dependencies(Some(evidence))?;
        verify_fixture_replay_identity(&replayed, next)?;
        // A replay hit may subsequently become an exact-result
        // miss. Exercise the same verified seed and live linker
        // observations again, without a new planning action.
        let mut seeded = plan.clone();
        let verified = seeded
            .revalidate_runtime_seed(Some(native), replay, None)
            .context("live link receipt did not qualify cold execution")?;
        assert!(seeded.seed_cold_runtime(verified.plan));
        let DependencyDecision::Verified { evidence, .. } =
            seeded.replay_runtime(Some(native), replay)?
        else {
            anyhow::bail!("seeded live link could not be revalidated");
        };
        seeded.spec.resolve_dependencies(Some(evidence))?;
        verify_fixture_replay_identity(&seeded, next)?;
        Ok(())
    }

    fn execute_observed_fixture(
        plan: &CompilerPlan,
        store: &NativeStore,
        policy: &ExecutionPolicy,
    ) -> Result<(
        crate::build_runtime::CapturedExecution,
        CompilerPlan,
        Vec<crate::build_runtime::runtime_receipt::RuntimeReceipt>,
    )> {
        let (result, plan, receipts, _) =
            execute_observed_fixture_with_discovery(plan, store, policy)?;
        Ok((result, plan, receipts))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "fixture owns one observed execution transaction, including incremental state and its paired continuation callbacks"
    )]
    fn execute_observed_fixture_with_discovery(
        plan: &CompilerPlan,
        store: &NativeStore,
        policy: &ExecutionPolicy,
    ) -> Result<(
        crate::build_runtime::CapturedExecution,
        CompilerPlan,
        Vec<crate::build_runtime::runtime_receipt::RuntimeReceipt>,
        crate::build_runtime::wire::DependencyDiscovery,
    )> {
        use crate::build_runtime::{
            Checkpoint, LinkExecution, LiveLinker, ObservationAttempt, ObservedIncrementalSeed,
            execute_observed,
            wire::{
                DependencyDecision, DependencyDiscovery, DependencyRequest, LinkRequest,
                RuntimeDependencies,
            },
        };
        let RuntimeDependencies::Observe { max_attempts } = plan.spec.runtime_dependencies else {
            anyhow::bail!("fixture requires runtime observation");
        };
        let native = plan
            .spec
            .late_link
            .as_ref()
            .map(|_| test_preparation(&config()?))
            .transpose()?;
        let mut current = plan.clone();
        let mut receipts = Vec::new();
        let seed = ObservedIncrementalSeed::select(&current.spec, store, 64 << 20)?;
        let mut reuse_incremental = matches!(
            current.preflight_runtime(
                native.as_ref(),
                seed.as_ref().map(ObservedIncrementalSeed::proof),
                None,
                None,
            )?,
            DependencyDecision::Preflight { reuse: true }
        );
        let mut requests = vec![DependencyRequest::Preflight(
            seed.as_ref().map(|seed| Box::new(seed.proof().clone())),
        )];
        for _ in 0..max_attempts {
            let active = current.spec.input_trees();
            let leases = current
                .inputs
                .iter()
                .filter(|tree| active.contains(&tree.id()))
                .map(|tree| tree.import(store).map(Arc::new))
                .collect::<Result<Vec<_>>>()?;
            let state = RefCell::new((current.clone(), &mut requests));
            let mut resolve = |request: &LinkRequest,
                               execution: &LinkExecution<'_>,
                               checkpoint: &mut Checkpoint<'_>| {
                let mut state = state.borrow_mut();
                let (next, requests) = &mut *state;
                let native = native
                    .as_ref()
                    .context("missing fixture linker preparation")?;
                fixture_live_link(
                    &current, next, native, request, execution, checkpoint, requests,
                )
            };
            let mut linker = current
                .spec
                .late_link
                .as_ref()
                .map(|config| -> Result<_> {
                    Ok(LiveLinker {
                        control: config.control.clone(),
                        metadata_limit: 64 << 20,
                        max_requests: usize::try_from(config.max_requests)?,
                        resolve: &mut resolve,
                    })
                })
                .transpose()?;
            let mut retry = false;
            let mut approved_seed = None;
            let result = execute_observed(
                &current.spec,
                store,
                policy,
                &leases,
                || Ok(()),
                |_| {},
                ObservationAttempt {
                    early: None,
                    approve_early: None,
                    incremental_seed: seed.as_ref().filter(|_| reuse_incremental),
                    metadata_limit: 64 * 1024 * 1024,
                    linker: linker.as_mut(),
                    approve: &mut |_, receipt, _| {
                        let mut state = state.borrow_mut();
                        let (next, requests) = &mut *state;
                        let decision = if let Some(native) = &native {
                            next.resolve_runtime_attempt(
                                native,
                                &receipt,
                                current.spec.root.id,
                                &current.live_companions,
                            )?
                        } else {
                            runtime_dependencies::resolve(next, None, &receipt)?
                        };
                        if !matches!(decision, DependencyDecision::Verified { .. }) {
                            next.runtime_link_required.clear();
                            next.runtime_link_contexts.clear();
                            next.seen_live_companions.clear();
                        }
                        requests.push(DependencyRequest::Runtime(Box::new(receipt.clone())));
                        receipts.push(receipt);
                        match decision {
                            DependencyDecision::Verified {
                                evidence,
                                incremental_guard,
                                seed,
                            } => {
                                approved_seed = Some(*seed);
                                next.spec.resolve_dependencies(Some(evidence))?;
                                Ok(Some(incremental_guard))
                            }
                            DependencyDecision::Retry | DependencyDecision::RetryCold => {
                                retry = true;
                                Ok(None)
                            }
                            _ => anyhow::bail!("unexpected fixture runtime decision"),
                        }
                    },
                },
            )?;
            let (next, _) = state.into_inner();
            if let Some(mut result) = result {
                let discovery = DependencyDiscovery::from_execution(
                    requests,
                    &next.spec.root,
                    next.spec.action_request()?.working_producer.as_ref(),
                    approved_seed,
                    |id| {
                        Ok(next
                            .inputs
                            .iter()
                            .find(|tree| tree.id() == id)
                            .context("missing fixture discovery input")?
                            .manifest())
                    },
                )?;
                if let (Some(native), DependencyDiscovery::Runtime(replay)) = (&native, &discovery)
                {
                    verify_fixture_link_replay(plan, &next, native, replay)?;
                }
                result.qualify_incremental(&discovery)?;
                return Ok((result, next, receipts, discovery));
            }
            if retry {
                reuse_incremental = false;
            }
            current = next;
        }
        anyhow::bail!("fixture runtime dependency closure did not converge")
    }

    fn publish_fixture_trees(
        plan: &CompilerPlan,
        result: &crate::build_runtime::CapturedExecution,
    ) -> Result<()> {
        let manifest = result
            .successful_result()
            .context("missing fixture result")?;
        for (name, destination) in &plan.destinations {
            let Some(artifact) = manifest.outputs.get(name) else {
                ensure!(
                    !plan.spec.outputs[name].required,
                    "missing required fixture output"
                );
                continue;
            };
            let tree = match artifact {
                Artifact::GeneratedTree(tree) => tree,
                Artifact::File { blob, .. } => {
                    std::io::copy(
                        &mut result.open_blob(blob.id)?,
                        &mut std::fs::File::create(destination)?,
                    )?;
                    continue;
                }
                _ => anyhow::bail!("unexpected fixture output"),
            };
            let staged = crate::build_runtime::materialize_tree(
                tree,
                destination.parent().context("stage parent")?,
                &mut || Ok(()),
                |blob, path, _| {
                    std::io::copy(
                        &mut result.open_blob(blob.id)?,
                        &mut std::fs::File::create(path)?,
                    )?;
                    Ok(())
                },
            )?;
            staged.publish(destination)?;
        }
        Ok(())
    }

    // Keep immutable compiler inputs in one store across compatible planning
    // cases. Every invocation still discovers and executes its own plan in a
    // fresh source root, with no imported action-result index.
    struct CompilerPlanFixture {
        store: NativeStore,
        digests: SourceDigestCache,
        rt: tokio::runtime::Runtime,
        config: Config,
        creator: ProcessCommandCreator,
        root: tempfile::TempDir,
    }

    impl CompilerPlanFixture {
        fn new() -> Result<Self> {
            let root = tempfile::tempdir()?;
            Ok(Self {
                store: NativeStore::open(&root.path().join("native-store"))?,
                digests: SourceDigestCache::default(),
                rt: tokio::runtime::Runtime::new()?,
                config: config()?,
                creator: ProcessCommandCreator::new(&Client::new_num(1)),
                root,
            })
        }
    }

    fn verify_compilation(
        fixture: &CompilerPlanFixture,
        executable: &Path,
        args: &[&str],
        name: &str,
        source: &str,
        split_link: bool,
        setup: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<()> {
        let temp = tempfile::tempdir_in(fixture.root.path())?;
        let cwd = temp.path().canonicalize()?;
        prepare_compiler_fixture(&cwd, args, name, source)?;
        setup(&cwd)?;
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let environment = vec![("PATH".into(), "/usr/bin:/bin".into())];
        let hashed = hash_test_invocation(
            &fixture.rt,
            &fixture.creator,
            executable,
            &cwd,
            &args,
            &environment,
            &fixture.config,
        )?;
        let rust = executable.file_name() == Some(std::ffi::OsStr::new("rustc"));
        verify_caller_dep_info(&cwd, &args, rust)?;
        let (plan, replay) =
            plan_fixture_compilation(hashed, &cwd, &fixture.config, split_link, &fixture.digests)?;
        if split_link
            && args
                .iter()
                .any(|arg| arg == "fixture_dep=deps/libfixture_dep.rmeta")
        {
            assert!(
                !plan.link_metadata.is_empty(),
                "missing compiler-selected metadata role"
            );
        }
        let (result, producer) = execute_fixture_plan_with_key(&plan, &fixture.store, &cwd)?;
        let replayed = replay
            .as_ref()
            .map(|link| {
                verify_fixture_link(
                    link,
                    &plan,
                    &fixture.store,
                    (&result, producer),
                    &cwd,
                    name,
                    args.iter().any(|arg| arg == "static=fixture"),
                )
            })
            .transpose()?;
        let reference_command = reference_compile(executable, &cwd, &args, &environment, rust)?;
        if let Some(replayed) = replayed {
            for (path, bytes) in replayed.outputs {
                assert_eq!(ContentId::of(&bytes), ContentId::of(&std::fs::read(path)?));
            }
        } else {
            compare_fixture_outputs(&plan, &result, &reference_command)?;
        }
        assert!(!cwd.join("unexpected-archive-cache").exists());
        Ok(())
    }

    fn plan_fixture_compilation(
        hashed: super::super::HashResult,
        cwd: &Path,
        config: &Config,
        split_link: bool,
        digests: &SourceDigestCache,
    ) -> Result<(CompilerPlan, Option<NativeLink>)> {
        let compilation = hashed.compilation;
        let mut transformer = dist::PathTransformer::new();
        let mut remote = compilation.generate_native_command(&mut transformer)?;

        remote.validate_observed_environment(&compilation.dist_environment_dependencies())?;
        let expected = compilation
            .outputs()
            .filter(|output| output.key != "d")
            .collect::<Vec<_>>();
        let mut replay = None;
        let outputs = if split_link {
            let layout = compilation
                .native_link_layout()
                .context("linked Rust invocation did not select split linking")?
                .clone();
            let link = NativeLink::prepare(
                layout,
                &mut remote,
                &transformer,
                expected,
                cwd.to_path_buf(),
                &config.compiler_aliases,
            )?;
            let outputs = link.outputs();
            replay = Some(link);
            outputs
        } else {
            assert!(compilation.native_link_layout().is_none());
            expected
                .into_iter()
                .map(|output| {
                    let output = NativeOutput::file(cwd, output);
                    if let Some(directory) = compilation.native_private_output_directory() {
                        output.in_private_directory(directory)
                    } else {
                        Ok(output)
                    }
                })
                .collect::<Result<Vec<_>>>()?
        };
        if compilation.native_rust_incremental() {
            remote
                .arguments
                .insert(0, crate::build_runtime::RUST_INCREMENTAL_ARGUMENT.into());
        }
        let layout = transformer.fork_layout();
        let platform = ContentId::of(b"test");
        let caller_outputs = compilation.native_caller_outputs();
        let mut plan = CompilerPlan::prepare(
            remote,
            cwd,
            (outputs, compilation.native_scratch_directories()),
            layout,
            compilation.into_native_packaging(transformer)?,
            (platform, &hashed.key),
            (digests, None),
        )?;
        plan.declare_caller_outputs(cwd, caller_outputs)?;
        if let Some(link) = &replay {
            plan.runtime_private_outputs
                .extend(link.private_outputs.iter().cloned());
        }
        Ok((plan, replay))
    }

    fn prepare_compiler_fixture(cwd: &Path, args: &[&str], name: &str, source: &str) -> Result<()> {
        std::fs::write(cwd.join(name), source)?;
        std::fs::create_dir(cwd.join("build"))?;
        if args.contains(&"static=fixture") {
            for directory in ["first", "second"] {
                std::fs::create_dir(cwd.join(directory))?;
                std::fs::write(
                    cwd.join(directory).join("fixture.c"),
                    "int fixture(void) { return 49; }\n",
                )?;
                ensure!(
                    process::Command::new("cc")
                        .current_dir(cwd.join(directory))
                        .args(["-c", "fixture.c", "-o", "fixture.o"])
                        .status()?
                        .success(),
                    "fixture C compile failed"
                );
                ensure!(
                    process::Command::new("ar")
                        .current_dir(cwd.join(directory))
                        .args(["crs", "libfixture.a", "fixture.o"])
                        .status()?
                        .success(),
                    "fixture archive creation failed"
                );
            }
        }
        Ok(())
    }

    fn verify_caller_dep_info(cwd: &Path, args: &[OsString], rust: bool) -> Result<()> {
        if rust && args.iter().any(|arg| arg == "--emit=link,dep-info") {
            let dep_info = std::fs::read_to_string(cwd.join("build/input-stage.d"))?;
            let target = dep_info
                .lines()
                .find_map(|line| line.strip_prefix("build/input-stage.d: "))
                .context("missing caller-owned dependency-file target")?;
            assert!(
                target
                    .split_ascii_whitespace()
                    .any(|path| path == "input.rs")
            );
            assert!(dep_info.lines().any(|line| line == "input.rs:"));
        }
        Ok(())
    }

    struct FixtureLinkResult {
        outputs: BTreeMap<PathBuf, Vec<u8>>,
        provisional: CompilerPlan,
        verified: CompilerPlan,
        replay: Box<crate::build_runtime::wire::WorkingRuntimeReplay>,
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exercise a complete split-link execution and dependency replay"
    )]
    fn verify_fixture_link(
        link: &NativeLink,
        plan: &CompilerPlan,
        store: &NativeStore,
        generated: (
            &crate::build_runtime::CapturedExecution,
            crate::build_runtime::ActionKey,
        ),
        cwd: &Path,
        name: &str,
        static_fixture: bool,
    ) -> Result<FixtureLinkResult> {
        let (result, producer) = generated;
        let manifest = result
            .successful_result()
            .context("missing compiler fixture result")?;
        let mut replayed = BTreeMap::new();
        let readers = manifest
            .blobs()?
            .into_keys()
            .map(|id| Ok((id, result.open_file(id)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let encoding = result.physical_encoding();
        let provider = ReferenceBlobProvider::new(move |blob| {
            use std::os::fd::AsRawFd;
            let pinned = readers.get(&blob.id).context("missing captured blob")?;
            let file = std::fs::File::open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
            Ok(Box::new(crate::build_runtime::BlobReader::open(
                file, encoding,
            )?))
        });
        let (mut link_plan, artifact) = link.plan(plan, manifest, producer, &provider)?;
        verify_metadata_retention(&link_plan)?;
        verify_static_fixture_selection(&link_plan, cwd, static_fixture)?;
        let native = test_preparation(&config()?)?;
        prepare_live_link(&native, &mut link_plan, Arc::clone(&link.inputs))?;
        verify_provisional_metadata_omission(&link_plan)?;
        let policy = ExecutionPolicy {
            platform: link_plan.spec.platform,
            bubblewrap: "/usr/bin/bwrap".into(),
            scratch: cwd.to_owned(),
            timeout: Duration::from_secs(60),
            max_result_bytes: 64 * 1024 * 1024,
            compiler_cgroup: None,
        };
        let provisional = link_plan.clone();
        let (linked, mut link_plan, receipts, discovery) =
            execute_observed_fixture_with_discovery(&link_plan, store, &policy)?;
        let crate::build_runtime::wire::DependencyDiscovery::WorkingRuntime(replay) = discovery
        else {
            anyhow::bail!("missing opaque producer discovery");
        };
        verify_fixture_link_replay(&provisional, &link_plan, &native, &replay.runtime)?;
        if !linked.status().success() {
            let mut stderr = Vec::new();
            if let Some(blob) = linked.diagnostics().1 {
                linked.open_blob(blob.id)?.read_to_end(&mut stderr)?;
            }
            anyhow::bail!(
                "isolated live link failed: {}",
                String::from_utf8_lossy(&stderr)
            );
        }
        let (root, members) = link_plan
            .spec
            .root
            .recipe
            .compose_prepared_membership(&link_plan.inputs)?;
        {
            let source_path = TreePath::new(
                cwd.join(name)
                    .strip_prefix("/")?
                    .as_os_str()
                    .as_bytes()
                    .to_vec(),
            )?;
            assert!(plan.codegen_only.contains(&source_path));
            assert!(!root.entries.contains_key(&source_path) || members.contains(&source_path));
        }
        verify_observed_link_metadata(plan, &mut link_plan, &root, &members, &receipts)?;
        if cwd.join("deps/libfixture_dep.rlib").is_file() {
            let path = TreePath::new(
                cwd.join("deps/libfixture_dep.rlib")
                    .strip_prefix("/")?
                    .as_os_str()
                    .as_bytes()
                    .to_vec(),
            )?;
            let projection = link_plan
                .archive_projections
                .get(&path)
                .context("local Rust archive was not projected for the actual link")?;
            assert_ne!(projection.original, projection.projected);
        }
        publish_fixture_trees(&link_plan, &linked)?;
        NativeLink::join_companions(NativeLink::stage_companions(&link_plan))?;
        link.publish(&artifact)?;
        for output in &link.expected {
            let physical = cwd.join(&output.path);
            if output.optional && !physical.exists() {
                continue;
            }
            replayed.insert(physical.clone(), std::fs::read(physical)?);
        }
        ensure!(
            !replayed.is_empty(),
            "remote link task did not produce an artifact"
        );
        assert!(!cwd.join("build/input-stage.rlink").exists());
        Ok(FixtureLinkResult {
            outputs: replayed,
            provisional,
            verified: link_plan,
            replay,
        })
    }

    fn verify_provisional_metadata_omission(plan: &CompilerPlan) -> Result<()> {
        let root = plan.spec.root.recipe.compose_prepared(&plan.inputs)?;
        for path in &plan.link_metadata {
            assert!(
                !root.entries.contains_key(path),
                "frontend metadata was admitted before live linking: {path:?}"
            );
        }
        Ok(())
    }

    fn verify_observed_link_metadata(
        original: &CompilerPlan,
        executed: &mut CompilerPlan,
        root: &TreeManifest,
        members: &BTreeSet<TreePath>,
        receipts: &[crate::build_runtime::runtime_receipt::RuntimeReceipt],
    ) -> Result<()> {
        let receipt = receipts
            .last()
            .context("missing final observed link receipt")?;
        for path in &original.link_metadata {
            if !root.entries.contains_key(path) || members.contains(path) {
                continue;
            }
            // Live rustc/linker observations supersede frontend-only role
            // hints. A metadata file may be omitted at admission, but must
            // be restored if the real linker process looks it up. Require
            // both exact original bytes and evidence from the approved
            // attempt, not merely a discovery from a discarded attempt.
            runtime_dependencies::verify_requires_content(executed, receipt, path)?;
            assert_eq!(
                root.entries.get(path),
                original.inputs[1].manifest().entries.get(path),
                "observed frontend metadata must retain exact original representation: {path:?}"
            );
        }
        Ok(())
    }

    fn verify_metadata_retention(plan: &CompilerPlan) -> Result<()> {
        if plan.link_metadata.is_empty() {
            return Ok(());
        }
        for (required, compatible) in [(&plan.link_metadata, true), (&BTreeSet::new(), false)] {
            let mut projected = plan.clone();
            projected.project_link_sources(required, compatible)?;
            for path in &plan.link_metadata {
                assert_eq!(
                    projected.inputs[1].manifest().entries.get(path),
                    plan.inputs[1].manifest().entries.get(path)
                );
            }
        }
        Ok(())
    }

    fn verify_static_fixture_selection(
        link_plan: &CompilerPlan,
        cwd: &Path,
        static_fixture: bool,
    ) -> Result<()> {
        if static_fixture {
            let root = link_plan
                .spec
                .root
                .recipe
                .compose_prepared(&link_plan.inputs)?;
            for (directory, selected) in [("first", true), ("second", false)] {
                let path = TreePath::new(
                    cwd.join(directory)
                        .join("libfixture.a")
                        .strip_prefix("/")?
                        .as_os_str()
                        .as_bytes()
                        .to_vec(),
                )?;
                assert_eq!(root.entries.contains_key(&path), selected);
            }
        }
        Ok(())
    }

    fn reference_compile(
        executable: &Path,
        cwd: &Path,
        args: &[OsString],
        environment: &[(OsString, OsString)],
        rust: bool,
    ) -> Result<process::Command> {
        let mut reference_command = process::Command::new(executable);
        reference_command.env_clear();
        if rust {
            reference_command.arg(format!(
                "--remap-path-prefix={}=/sccache/cwd",
                cwd.display()
            ));
            reference_command.envs([
                ("LANG", "C"),
                ("LC_ALL", "C"),
                ("TZ", "UTC"),
                ("HOME", "/tmp"),
                ("TMPDIR", "/tmp"),
            ]);
        }
        // rustc includes the requested emit set in the crate's metadata
        // fingerprint, even when object code and link metadata are identical.
        // Native execution deliberately delivers dep-info at the caller; its
        // normalized artifact contract is --emit=link. The dependency file
        // itself was checked above, independently of the compiler artifact.
        let reference_args = args.iter().map(|arg| {
            if rust && arg == "--emit=link,dep-info" {
                std::ffi::OsStr::new("--emit=link")
            } else {
                arg.as_os_str()
            }
        });
        let reference = reference_command
            .args(reference_args)
            .current_dir(cwd)
            .envs(environment.iter().map(|(key, value)| (key, value)))
            .output()?;
        ensure!(
            reference.status.success(),
            "local compiler failed: {}",
            String::from_utf8_lossy(&reference.stderr)
        );
        Ok(reference_command)
    }

    fn compare_fixture_outputs(
        plan: &CompilerPlan,
        result: &crate::build_runtime::CapturedExecution,
        reference_command: &process::Command,
    ) -> Result<()> {
        let manifest = result
            .successful_result()
            .context("missing compiler fixture result")?;
        for (name, output) in &manifest.outputs {
            let mut bytes = Vec::new();
            let crate::build_runtime::Artifact::File { blob, .. } = output else {
                anyhow::bail!("expected file output");
            };
            result.open_blob(blob.id)?.read_to_end(&mut bytes)?;
            let expected = std::fs::read(&plan.destinations[name])?;
            if bytes != expected
                && Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rlib"))
            {
                let members = |archive: &[u8]| -> Result<Vec<_>> {
                    object::read::archive::ArchiveFile::parse(archive)?
                        .members()
                        .map(|member| {
                            let member = member?;
                            let data = member.data(archive)?;
                            Ok((
                                String::from_utf8_lossy(member.name()).into_owned(),
                                data.len(),
                                ContentId::of(data),
                            ))
                        })
                        .collect()
                };
                eprintln!("worker command: {:?}", plan.spec.command);
                eprintln!("reference command: {reference_command:?}");
                eprintln!("worker archive: {:?}", members(&bytes)?);
                eprintln!("reference archive: {:?}", members(&expected)?);
            }
            assert_eq!(
                ContentId::of(&bytes),
                ContentId::of(&expected),
                "output {name} differs from local compile"
            );
        }
        Ok(())
    }

    fn cxx_cargo_plan(
        rt: &tokio::runtime::Runtime,
        root: &Path,
        compiler_path: &Path,
        digests: &SourceDigestCache,
        alternate: bool,
    ) -> Result<CompilerPlan> {
        let target = root.join("target");
        let profile = target.join("debug");
        let package = if alternate {
            "another-package-fedcba9876543210"
        } else {
            "boringssl-0123456789abcdef"
        };
        let out = profile.join("build").join(package).join("out");
        let cwd = out.join("native-cxx/build");
        for directory in [&cwd, &profile.join("deps"), &profile.join("bin")] {
            std::fs::create_dir_all(directory)?;
        }
        let source = out.join("input.cc");
        std::fs::write(
            &source,
            "#include <vector>\nextern \"C\" int size() { std::vector<int> a{1,2,3}; return a.size(); }\nextern \"C\" const char* file() { return __FILE__; }\n",
        )?;
        let environment = vec![
            (
                "PATH".into(),
                format!(
                    "{}:/usr/bin:/bin:{}",
                    if alternate { "/bin" } else { "/usr/bin" },
                    profile.join("bin").display()
                )
                .into(),
            ),
            (
                "LD_LIBRARY_PATH".into(),
                format!(
                    "{}:{}:{}",
                    profile.join("deps").display(),
                    profile.display(),
                    root.join("missing").display()
                )
                .into(),
            ),
            ("OUT_DIR".into(), out.as_os_str().into()),
            (
                "SCCACHE_CANONICAL_TARGET_ROOT".into(),
                target.as_os_str().into(),
            ),
            ("SCCACHE_EXPERIMENTAL_CANONICAL_RUST".into(), "1".into()),
            ("LANG".into(), "C".into()),
        ];
        let args = vec![
            "-g".into(),
            "-O2".into(),
            "-MMD".into(),
            "-MF".into(),
            cwd.join("input.d").into_os_string(),
            "-c".into(),
            source.into_os_string(),
            "-o".into(),
            cwd.join(if alternate { "renamed.o" } else { "input.o" })
                .into_os_string(),
        ];
        let config = config()?;

        let creator = ProcessCommandCreator::new(&Client::new_num(1));
        let hash = hash_test_invocation(
            rt,
            &creator,
            compiler_path,
            &cwd,
            &args,
            &environment,
            &config,
        )?;
        let compilation = hash.compilation;
        let mut transformer = dist::PathTransformer::new();
        let mut remote = compilation.generate_native_command(&mut transformer)?;

        let (outputs, layout, packagers) = prepare_dispatch(
            compilation,
            &mut remote,
            transformer,
            &cwd,
            &mut None,
            &config.compiler_aliases,
        )?;
        assert!(
            remote
                .arguments
                .windows(2)
                .any(|args| args == ["-o", "/out/object.o"])
        );
        assert_eq!(
            outputs[0].destination,
            cwd.join(if alternate { "renamed.o" } else { "input.o" })
        );
        CompilerPlan::prepare(
            remote,
            &cwd,
            (outputs, Vec::new()),
            layout,
            packagers,
            (ContentId::of(b"test"), &hash.key),
            (digests, None),
        )
    }

    /// Build the same cold replay record used for cache lookup, from the
    /// final approved root and observed attempts. Intermediate attempts are
    /// not executable against a fresh provisional namespace.
    fn cold_fixture_runtime_replay(
        discovery: crate::build_runtime::wire::DependencyDiscovery,
    ) -> Result<Box<crate::build_runtime::wire::RuntimeReplay>> {
        let crate::build_runtime::wire::DependencyDiscovery::Runtime(replay) = discovery else {
            anyhow::bail!("missing runtime discovery");
        };
        Ok(replay)
    }

    fn execute_cxx_cargo_plan(
        plan: &CompilerPlan,
        store: &NativeStore,
        scratch: &Path,
    ) -> Result<(
        crate::build_runtime::ResultManifest,
        crate::build_runtime::ActionFingerprint,
        Option<Box<crate::build_runtime::wire::RuntimeReplay>>,
    )> {
        let (result, complete, replay) = if plan.spec.runtime_dependencies.observes() {
            let policy = ExecutionPolicy {
                platform: plan.spec.platform,
                bubblewrap: "/usr/bin/bwrap".into(),
                scratch: scratch.to_owned(),
                timeout: Duration::from_secs(60),
                max_result_bytes: 64 * 1024 * 1024,
                compiler_cgroup: None,
            };
            let (result, complete, _, discovery) =
                execute_observed_fixture_with_discovery(plan, store, &policy)?;
            let replay = cold_fixture_runtime_replay(discovery)?;
            (result, complete, Some(replay))
        } else {
            (
                execute_fixture_plan(plan, store, scratch)?,
                plan.clone(),
                None,
            )
        };
        let manifest = result
            .successful_result()
            .context("missing C++ result")?
            .clone();
        let staged = manifest
            .blobs()?
            .into_iter()
            .map(|(id, size)| {
                store.stage_expected(
                    crate::build_runtime::BlobRef { id, size },
                    result.open_blob(id)?,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        let fingerprint = complete.spec.action_request()?.action_fingerprint()?;
        store.publish(&fingerprint, &manifest, staged, ActionMode::Reuse)?;
        Ok((manifest, fingerprint, replay))
    }

    #[test]
    #[ignore = "requires GCC and Linux Bubblewrap"]
    fn native_static_probe_reuses_success_and_failure_across_directories() -> Result<()> {
        use super::super::{
            Language,
            c::{CCompilerKind, ParsedArguments, static_probe_compilation},
            gcc::Gcc,
            static_probe,
        };
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let first = root.join("first");
        let second = root.join("second");
        std::fs::create_dir_all(&first)?;
        std::fs::create_dir_all(&second)?;
        let compiler = which::which_in("gcc", Some("/usr/bin:/bin"), &root)?;
        let config = config()?;
        let digests = SourceDigestCache::default();
        let store = NativeStore::open(&root.join("cas"))?;
        let environment = vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LANG".into(), "C".into()),
            ("LC_ALL".into(), "C".into()),
        ];
        let policy = ExecutionPolicy {
            platform: ContentId::of(b"test"),
            bubblewrap: "/usr/bin/bwrap".into(),
            scratch: root,
            timeout: Duration::from_secs(60),
            max_result_bytes: 64 * 1024 * 1024,
            compiler_cgroup: None,
        };
        // One genuinely successful object and one deterministic frontend
        // error. The second caller must obtain the first caller's actual
        // result, not a separately synthesized object or compiler exit code.
        for (text, success) in [
            ("int answer(void) { return 42; }", true),
            ("int answer(void) { return undeclared_name; }", false),
        ] {
            let plan = |cwd: &Path, output: &str, flags: &[&str]| -> Result<CompilerPlan> {
                std::fs::write(cwd.join("conftest.c"), text)?;
                let input = cwd.join("conftest.c");
                let mut args = ParsedArguments::test_compile(
                    input.to_str().context("non-UTF8 fixture")?,
                    output,
                    Language::C,
                );
                args.common_args = flags.iter().copied().map(OsString::from).collect();
                let source =
                    static_probe::capture(CCompilerKind::Gcc, &args, cwd, None, &environment)
                        .context("fixture should be statically closed")?;
                assert!(source.closed);
                let key = source.identity();
                let compilation = static_probe_compilation(
                    Gcc {
                        gplusplus: false,
                        version: None,
                        assembler_digest: None,
                    },
                    compiler.clone(),
                    args,
                    source,
                    cwd.to_owned(),
                    environment.clone(),
                );
                let scratch = compilation.native_scratch_directories();
                let caller_outputs = compilation.native_caller_outputs();
                let mut transformer = dist::PathTransformer::new();
                let mut remote = compilation.generate_native_command(&mut transformer)?;
                let (outputs, layout, packaging) = prepare_dispatch(
                    compilation,
                    &mut remote,
                    transformer,
                    cwd,
                    &mut None,
                    &config.compiler_aliases,
                )?;
                let mut plan = CompilerPlan::prepare(
                    remote,
                    cwd,
                    (outputs, scratch),
                    layout,
                    packaging,
                    (policy.platform, &key),
                    (&digests, None),
                )?;
                plan.declare_caller_outputs(cwd, caller_outputs)?;
                Ok(plan)
            };
            assert_static_probe_replay(&first, &second, &store, &policy, success, plan)?;
        }
        Ok(())
    }

    fn assert_static_probe_replay(
        first: &Path,
        second: &Path,
        store: &NativeStore,
        policy: &ExecutionPolicy,
        success: bool,
        plan: impl Fn(&Path, &str, &[&str]) -> Result<CompilerPlan>,
    ) -> Result<()> {
        let a = plan(first, "first.o", &[])?;
        let b = plan(second, "second.o", &[])?;
        let initial = a.spec.action_request()?.action_fingerprint()?;
        let other = b.spec.action_request()?.action_fingerprint()?;
        assert_eq!(
            initial, other,
            "source/output directory changed the exact action"
        );
        let changed = plan(second, "different.o", &["-O2"])?;
        assert_ne!(
            initial,
            changed.spec.action_request()?.action_fingerprint()?
        );
        let result = execute_declared_once(&a, store, policy)?;
        assert_eq!(result.status().success(), success);
        let manifest = result
            .cacheable_result()
            .context("expected cacheable compiler result")?;
        let staged = manifest
            .blobs()?
            .into_iter()
            .map(|(id, size)| {
                store.stage_expected(
                    crate::build_runtime::BlobRef { id, size },
                    result.open_blob(id)?,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        store.publish(&initial, manifest, staged, ActionMode::Reuse)?;
        let hit = store
            .lookup(other.key()?)?
            .context("second source directory missed")?;
        assert_eq!(hit.manifest(), manifest);
        assert_eq!(hit.manifest().exit_code == 0, success);
        if !success {
            assert!(hit.manifest().outputs.is_empty());
            let blob = hit
                .manifest()
                .stderr
                .context("missing real error diagnostic")?;
            let mut diagnostic = Vec::new();
            hit.open_blob(blob.id)?.read_to_end(&mut diagnostic)?;
            let logical = Path::new(super::super::static_probe::ROOT).join("conftest.c");
            let diagnostic = super::super::static_probe::restore_diagnostics(
                diagnostic,
                &logical,
                &second.join("conftest.c"),
            );
            assert!(memchr::memmem::find(&diagnostic, b"undeclared_name").is_some());
            assert!(
                memchr::memmem::find(&diagnostic, logical.as_os_str().as_encoded_bytes()).is_none()
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires GCC and Linux Bubblewrap"]
    fn native_tokenless_probe_reuses_declared_identity() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let cwd = root.join("source");
        std::fs::create_dir_all(cwd.join(".tmp_123"))?;
        let compiler = which::which_in("gcc", Some("/usr/bin:/bin"), &cwd)?;
        let rt = tokio::runtime::Runtime::new()?;
        let creator = ProcessCommandCreator::new(&Client::new_num(1));
        let config = config()?;
        let digests = SourceDigestCache::default();
        let environment = vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LANG".into(), "C".into()),
        ];
        let plan = |flag: &str| -> Result<_> {
            let args = [
                "-Werror",
                flag,
                "-c",
                "-x",
                "c",
                "/dev/null",
                "-o",
                ".tmp_123/tmp",
            ]
            .map(OsString::from);
            let hash =
                hash_test_invocation(&rt, &creator, &compiler, &cwd, &args, &environment, &config)?;
            let frontend = hash.key;
            let compilation = hash.compilation;
            let scratch = compilation.native_scratch_directories();
            let caller_outputs = compilation.native_caller_outputs();
            let mut transformer = dist::PathTransformer::new();
            let mut remote = compilation.generate_native_command(&mut transformer)?;
            let (outputs, layout, packagers) = prepare_dispatch(
                compilation,
                &mut remote,
                transformer,
                &cwd,
                &mut None,
                &config.compiler_aliases,
            )?;
            let mut plan = CompilerPlan::prepare(
                remote,
                &cwd,
                (outputs, scratch),
                layout,
                packagers,
                (ContentId::of(b"test"), &frontend),
                (&digests, None),
            )?;
            plan.declare_caller_outputs(&cwd, caller_outputs)?;
            Ok((frontend, plan))
        };
        let (frontend, first) = plan("-fstack-protector-strong")?;
        let (other_frontend, second) = plan("-Wimplicit-fallthrough")?;
        assert_eq!(
            frontend, other_frontend,
            "canonical tokenless frontend identity; commands {:?} vs {:?}",
            first.spec.command.arguments, second.spec.command.arguments
        );
        let a = first.spec.action_request()?.action_fingerprint()?;
        let b = second.spec.action_request()?.action_fingerprint()?;
        assert_eq!(
            a,
            b,
            "different initial components: {:?}; command {:?} vs {:?}",
            a.differing_components(&b),
            first.spec.command.arguments,
            second.spec.command.arguments
        );
        let store = NativeStore::open(&root.join("cas"))?;
        let (result, verified, replay) = execute_cxx_cargo_plan(&first, &store, &root)?;
        assert!(replay.is_none());
        let other = second.spec.action_request()?.action_fingerprint()?;
        assert_eq!(verified, other);
        let hit = store
            .lookup(other.key()?)?
            .context("equivalent tokenless probe missed")?;
        assert_eq!(hit.manifest(), &result);
        Ok(())
    }

    #[test]
    #[ignore = "requires real g++ and Linux Bubblewrap"]
    fn native_cxx_cargo_search_environment_is_independent_of_build_root() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let rt = tokio::runtime::Runtime::new()?;
        let compiler = which::which_in("g++", Some("/usr/bin:/bin"), temp.path())?;
        let digests = SourceDigestCache::default();
        let first = cxx_cargo_plan(&rt, &temp.path().join("first"), &compiler, &digests, false)?;
        let second = cxx_cargo_plan(&rt, &temp.path().join("second"), &compiler, &digests, true)?;
        assert_eq!(
            first.spec.command.environment[b"PATH".as_slice()],
            b"/__sccache/toolchain/bin"
        );
        assert!(
            !first
                .spec
                .command
                .environment
                .contains_key(b"LD_LIBRARY_PATH".as_slice())
        );
        assert!(
            !second
                .spec
                .command
                .environment
                .contains_key(b"LD_LIBRARY_PATH".as_slice())
        );
        let fingerprint = first.spec.action_request()?.action_fingerprint()?;
        let other = second.spec.action_request()?.action_fingerprint()?;
        if fingerprint != other {
            eprintln!(
                "first command: {:?}\nsecond command: {:?}",
                first.spec.command, second.spec.command
            );
            let first_tree = first.spec.root.recipe.compose_prepared(&first.inputs)?;
            let second_tree = second.spec.root.recipe.compose_prepared(&second.inputs)?;
            for path in first_tree.entries.keys().chain(
                second_tree
                    .entries
                    .keys()
                    .filter(|path| !first_tree.entries.contains_key(*path)),
            ) {
                let a = first_tree.entries.get(path);
                let b = second_tree.entries.get(path);
                if a != b {
                    eprintln!("runtime input difference {path:?}: {a:?} vs {b:?}");
                }
            }
        }
        assert_eq!(
            fingerprint,
            other,
            "different components: {:?}",
            fingerprint.differing_components(&other)
        );
        let store = NativeStore::open(&temp.path().join("cas"))?;
        let (first_result, verified, replay) = execute_cxx_cargo_plan(&first, &store, temp.path())?;
        let mut replayed = second.clone();
        if let Some(replay) = replay {
            runtime_dependencies::restore_seed(&mut replayed, None, &replay.seed)?;
            let decision = runtime_dependencies::resolve(&mut replayed, None, &replay.receipt)?;
            let crate::build_runtime::wire::DependencyDecision::Verified { evidence, .. } =
                decision
            else {
                anyhow::bail!("relocated C++ runtime receipt is no longer valid");
            };
            replayed.spec.resolve_dependencies(Some(evidence))?;
        }
        let other = replayed.spec.action_request()?.action_fingerprint()?;
        assert_eq!(verified, other);
        let hit = store
            .lookup(other.key()?)?
            .context("second root missed the first result")?;
        assert_eq!(hit.manifest(), &first_result);
        drop(hit);
        let (second_result, second_verified, _) =
            execute_cxx_cargo_plan(&second, &store, temp.path())?;
        assert_eq!(verified, second_verified);
        assert_eq!(
            first_result, second_result,
            "independent sandbox executions differed"
        );
        assert_eq!(store.duplicate_misses()?.total.identical_outputs, 0);
        Ok(())
    }

    #[test]
    #[ignore = "requires GCC and Linux Bubblewrap"]
    fn native_cargo_marked_target_relocation() -> Result<()> {
        verify_native_cargo_marked_target_relocation(
            "gcc",
            "native.cc",
            b"extern const char *const path = __FILE__;\n",
            true,
        )
    }

    #[test]
    #[ignore = "requires Clang and Linux Bubblewrap"]
    fn native_cargo_clang_assembly_target_relocation() -> Result<()> {
        for debug in [false, true] {
            verify_native_cargo_marked_target_relocation(
                "clang",
                "native.S",
                b".section .rodata\n.ascii __FILE__\n",
                debug,
            )?;
        }
        Ok(())
    }

    fn verify_native_cargo_marked_target_relocation(
        compiler: &str,
        filename: &str,
        contents: &[u8],
        debug: bool,
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let rt = tokio::runtime::Runtime::new()?;
        let compiler = which::which_in(compiler, Some("/usr/bin:/bin"), temp.path())?;
        let creator = ProcessCommandCreator::new(&Client::new_num(1));
        let config = config()?;
        let digests = SourceDigestCache::default();
        let cargo = temp.path().join("independent-registry-root");
        std::fs::create_dir_all(cargo.join("registry/src"))?;
        let plan = |package: &str| -> Result<_> {
            let target = temp.path().join(package).join("target");
            let out = target.join("debug/build").join(package).join("out");
            let cwd = out.join("build");
            std::fs::create_dir_all(&cwd)?;
            std::fs::write(target.join("CACHEDIR.TAG"), b"")?;
            let source = out.join(filename);
            std::fs::write(&source, contents)?;
            let environment = vec![
                ("PATH".into(), "/usr/bin:/bin".into()),
                ("LANG".into(), "C".into()),
                ("CARGO_HOME".into(), cargo.as_os_str().to_owned()),
                (
                    "CARGO_MANIFEST_DIR".into(),
                    temp.path().join(package).into_os_string(),
                ),
                ("OUT_DIR".into(), out.into_os_string()),
                (
                    "SCCACHE_CANONICAL_TARGET_ROOT".into(),
                    target.into_os_string(),
                ),
            ];
            let mut args = vec![
                "-c".into(),
                "-MD".into(),
                "-MF".into(),
                "native.d".into(),
                source.into_os_string(),
                "-o".into(),
                "native.o".into(),
            ];
            if debug {
                args.push("-g".into());
            }
            let hash =
                hash_test_invocation(&rt, &creator, &compiler, &cwd, &args, &environment, &config)?;
            let compilation = hash.compilation;
            let mut transformer = dist::PathTransformer::new();
            let mut remote = compilation.generate_native_command(&mut transformer)?;
            let (outputs, layout, packagers) = prepare_dispatch(
                compilation,
                &mut remote,
                transformer,
                &cwd,
                &mut None,
                &config.compiler_aliases,
            )?;
            CompilerPlan::prepare(
                remote,
                &cwd,
                (outputs, Vec::new()),
                layout,
                packagers,
                (ContentId::of(b"test"), &hash.key),
                (&digests, None),
            )
        };
        let first = plan("pkg-first")?;
        let second = plan("pkg-second-with-a-much-longer-physical-directory-name")?;
        assert_eq!(
            first.spec.command, second.spec.command,
            "relocated native commands differ"
        );
        let store = NativeStore::open(&temp.path().join("cas"))?;
        let (first_result, first_key, _) = execute_cxx_cargo_plan(&first, &store, temp.path())?;
        let (second_result, second_key, _) = execute_cxx_cargo_plan(&second, &store, temp.path())?;
        assert_eq!(
            first_key,
            second_key,
            "different components: {:?}",
            first_key.differing_components(&second_key)
        );
        assert_eq!(first_result, second_result);
        Ok(())
    }

    #[test]
    #[ignore = "requires GCC, ldd and Linux Bubblewrap"]
    fn native_relative_link_namespace_is_relocatable() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let compiler = which::which_in("gcc", Some("/usr/bin:/bin"), temp.path())?;
        let rt = tokio::runtime::Runtime::new()?;
        let config = config()?;
        let creator = ProcessCommandCreator::new(&Client::new_num(1));
        let first = root.join("first");
        let second = root.join("second");
        for base in [&first, &second] {
            std::fs::create_dir_all(base.join("build"))?;
            std::fs::create_dir_all(base.join("lib"))?;
        }
        // Independent compiler oracle fixture; the link plans under test
        // execute through the immutable native worker contract.
        std::fs::write(first.join("lib/main.c"), "int main(void) { return 0; }")?;
        let reference = process::Command::new(&compiler)
            .current_dir(first.join("lib"))
            .args(["-O2", "-c", "main.c", "-o", "main.o"])
            .output()?;
        ensure!(
            reference.status.success(),
            "fixture object compilation failed"
        );
        std::fs::copy(first.join("lib/main.o"), second.join("lib/main.o"))?;
        let digests = SourceDigestCache::default();
        let plan = |base: &Path, args: &[OsString]| -> Result<CompilerPlan> {
            let cwd = base.join("build");
            let env = vec![
                ("PATH".into(), "/usr/bin:/bin".into()),
                ("PWD".into(), cwd.clone().into_os_string()),
                (
                    "LD_LIBRARY_PATH".into(),
                    base.join("missing-loader").into_os_string(),
                ),
            ];
            let hash = hash_test_invocation(&rt, &creator, &compiler, &cwd, args, &env, &config)?;
            Ok(plan_fixture_compilation(hash, &cwd, &config, false, &digests)?.0)
        };
        let args = ["../lib/main.o", "-L../missing", "-o", "program"].map(OsString::from);
        let left = plan(&first, &args)?;
        let right = plan(&second, &args)?;
        assert_eq!(
            left.spec.command.cwd.as_bytes(),
            b"/__sccache/link-root/build"
        );
        let key = left.spec.action_request()?.action_fingerprint()?;
        let other = right.spec.action_request()?.action_fingerprint()?;
        assert_eq!(
            key,
            other,
            "different components: {:?}",
            key.differing_components(&other)
        );
        assert_ne!(left.destinations, right.destinations);
        for name in [b"PWD".as_slice(), b"LD_LIBRARY_PATH"] {
            assert!(
                [&left, &right].iter().all(|plan| !plan
                    .spec
                    .command
                    .environment
                    .contains_key(name))
            );
        }
        let store = NativeStore::open(&root.join("cas"))?;
        let left_result = execute_fixture_plan(&left, &store, &root)?;
        let right_result = execute_fixture_plan(&right, &store, &root)?;
        assert_eq!(
            left_result.successful_result(),
            right_result.successful_result()
        );
        let oracle = process::Command::new(&compiler)
            .current_dir(first.join("build"))
            .args(&args)
            .output()?;
        ensure!(oracle.status.success(), "reference link failed");
        compare_fixture_outputs(&left, &left_result, &process::Command::new(&compiler))?;

        // A literal external absolute operand is still independently planned.
        for base in [&first, &second] {
            let absolute_args = [
                base.join("lib/main.o").into_os_string(),
                "-L../missing".into(),
                "-o".into(),
                "program".into(),
            ];
            let physical = plan(base, &absolute_args)?;
            assert_eq!(
                physical.spec.command.cwd.as_bytes(),
                base.join("build").as_os_str().as_bytes()
            );
        }
        verify_relative_link_map(&plan, [&first, &second], &store, &root)
    }

    fn verify_relative_link_map(
        plan: &impl Fn(&Path, &[OsString]) -> Result<CompilerPlan>,
        roots: [&Path; 2],
        store: &NativeStore,
        scratch: &Path,
    ) -> Result<()> {
        let args = ["../lib/main.o", "-Wl,-Map,program.map", "-o", "program"].map(OsString::from);
        let left = plan(roots[0], &args)?;
        let right = plan(roots[1], &args)?;
        assert_eq!(
            left.spec.action_request()?.action_fingerprint()?,
            right.spec.action_request()?.action_fingerprint()?,
            "equivalent link maps must reuse the result across build roots"
        );
        let first = execute_fixture_plan(&left, store, scratch)?;
        let second = execute_fixture_plan(&right, store, scratch)?;
        let manifest = first.successful_result().context("first link failed")?;
        assert_eq!(Some(manifest), second.successful_result());
        let (name, _) = left
            .destinations
            .iter()
            .find(|(_, path)| path.ends_with("program.map"))
            .context("missing declared link map")?;
        let Artifact::File { blob, .. } = manifest.outputs.get(name).context("missing link map")?
        else {
            anyhow::bail!("link map is not a file");
        };
        let mut report = String::new();
        first.open_blob(blob.id)?.read_to_string(&mut report)?;
        assert!(report.contains("../lib/main.o"), "{report}");
        Ok(())
    }

    fn execute_declared_once(
        plan: &CompilerPlan,
        store: &NativeStore,
        policy: &ExecutionPolicy,
    ) -> Result<crate::build_runtime::CapturedExecution> {
        let leases = plan
            .inputs
            .iter()
            .map(|tree| tree.import(store).map(Arc::new))
            .collect::<Result<Vec<_>>>()?;
        let mut launches = 0;
        let captured = execute(
            &plan.spec,
            store,
            policy,
            &leases,
            None,
            || Ok(()),
            crate::build_runtime::ExecutionObserver {
                phase: |phase| {
                    if phase == crate::build_runtime::ExecutionPhase::Process {
                        launches += 1;
                    }
                },
                early: None,
            },
        )?;
        assert_eq!(launches, 1, "cold compilation must execute once");
        Ok(captured)
    }

    #[test]
    #[ignore = "requires GCC, ldd and Linux Bubblewrap"]
    fn native_c_header_probe_compiles_once_and_tracks_header_changes() -> Result<()> {
        let fixture = CompilerPlanFixture::new()?;
        let temp = tempfile::tempdir_in(fixture.root.path())?;
        let cwd = temp.path().canonicalize()?;
        std::fs::create_dir(cwd.join("include"))?;
        std::fs::write(
            cwd.join("conftest.c"),
            b"#include <stdio.h>\n#include \"probe.h\"\nconst char probe[] = PAYLOAD;\n",
        )?;
        let args = ["-Iinclude", "-c", "conftest.c", "-o", "conftest.o"].map(OsString::from);
        let environment = vec![("PATH".into(), "/usr/bin:/bin".into())];
        let mut previous = None;
        for payload in ["probe-first-payload", "probe-changed-payload"] {
            std::fs::write(
                cwd.join("include/probe.h"),
                format!("#define PAYLOAD \"{payload}\"\n"),
            )?;
            let hash = hash_test_invocation(
                &fixture.rt,
                &fixture.creator,
                Path::new("/usr/bin/gcc"),
                &cwd,
                &args,
                &environment,
                &fixture.config,
            )?;
            let (plan, _) =
                plan_fixture_compilation(hash, &cwd, &fixture.config, false, &fixture.digests)?;
            let key = plan.spec.action_request()?.action_fingerprint()?.key()?;
            assert_ne!(previous, Some(key));
            previous = Some(key);
            let policy = ExecutionPolicy {
                platform: plan.spec.platform,
                bubblewrap: "/usr/bin/bwrap".into(),
                scratch: fixture.root.path().to_owned(),
                timeout: Duration::from_secs(60),
                max_result_bytes: 64 * 1024 * 1024,
                compiler_cgroup: None,
            };
            let result = execute_declared_once(&plan, &fixture.store, &policy)?;
            let manifest = result.successful_result().context("header probe failed")?;
            let Artifact::File { blob, .. } =
                manifest.outputs.values().next().context("missing object")?
            else {
                anyhow::bail!("expected object file");
            };
            let mut object = Vec::new();
            result.open_blob(blob.id)?.read_to_end(&mut object)?;
            assert!(
                object
                    .windows(payload.len())
                    .any(|bytes| bytes == payload.as_bytes())
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires GCC, ldd and Linux Bubblewrap"]
    fn native_gcc_compiler_plan() -> Result<()> {
        verify_compilation(
            &CompilerPlanFixture::new()?,
            Path::new("/usr/bin/gcc"),
            &[
                "-c",
                "input.c",
                "-o",
                "build/input.o",
                "-MMD",
                "-MF",
                "build/input.d",
            ],
            "input.c",
            "int square(int x) { return x*x; }\n",
            false,
            |_| Ok(()),
        )
    }

    #[test]
    #[ignore = "requires GCC, ldd and Linux Bubblewrap"]
    fn native_runtime_caller_input_in_output_namespace() -> Result<()> {
        let fixture = CompilerPlanFixture::new()?;
        let temp = tempfile::tempdir_in(fixture.root.path())?;
        let cwd = temp.path().canonicalize()?;
        let projected = cwd.join("projected");
        std::fs::create_dir(&projected)?;
        std::fs::write(
            projected.join("payload.bin"),
            b"ordinary-output-directory-input",
        )?;
        std::fs::write(
            cwd.join("input.s"),
            b".section .rodata\n.incbin \"/out/payload.bin\"\n",
        )?;
        let args = ["-c", "input.s", "-o", "input.o"].map(OsString::from);
        let environment = vec![("PATH".into(), "/usr/bin:/bin".into())];
        let hash = hash_test_invocation(
            &fixture.rt,
            &fixture.creator,
            Path::new("/usr/bin/gcc"),
            &cwd,
            &args,
            &environment,
            &fixture.config,
        )?;
        let (mut plan, _) =
            plan_fixture_compilation(hash, &cwd, &fixture.config, false, &fixture.digests)?;
        let mut coordinates = dist::PathTransformer::new();
        coordinates.add_root_mapping(projected, "/out");
        plan.runtime_coordinates.push(coordinates.into_layout());
        let result = execute_fixture_plan(&plan, &fixture.store, &cwd)?;
        let manifest = result
            .successful_result()
            .context("missing assembly result")?;
        let Artifact::File { blob, .. } =
            manifest.outputs.values().next().context("missing object")?
        else {
            anyhow::bail!("expected a regular object file");
        };
        let mut bytes = Vec::new();
        result.open_blob(blob.id)?.read_to_end(&mut bytes)?;
        assert!(
            bytes
                .windows(b"ordinary-output-directory-input".len())
                .any(|part| part == b"ordinary-output-directory-input")
        );
        Ok(())
    }

    /// Recheck multiple real observation prefixes, then the complete receipt,
    /// against a prepared closure. Prefix approval is not result approval.
    fn verify_observed_prefixes(
        mut plan: CompilerPlan,
        verified: &CompilerPlan,
        replay: &crate::build_runtime::wire::RuntimeReplay,
    ) -> Result<()> {
        use crate::build_runtime::wire::DependencyDecision;
        let _ = env_logger::builder().is_test(true).try_init();
        runtime_dependencies::restore_seed(&mut plan, None, &replay.seed)?;
        let root = plan.spec.root.clone();
        let mut receipt = replay.receipt.clone();
        receipt.incremental_guard = None;
        let len = receipt.observations.len();
        for end in [len / 3, 2 * len / 3, len] {
            let mut prefix = receipt.clone();
            prefix.observations.truncate(end);
            prefix.validate()?;
            assert!(matches!(
                runtime_dependencies::resolve_early(&mut plan, root.id, &prefix),
                DependencyDecision::EarlyArtifact { approved: true }
            ));
            assert_eq!(plan.spec.root, root);
        }
        let DependencyDecision::Verified { evidence, .. } =
            runtime_dependencies::resolve(&mut plan, None, &receipt)?
        else {
            anyhow::bail!("complete receipt could not be verified after prefixes");
        };
        assert_eq!(plan.spec.root, root);
        plan.spec.resolve_dependencies(Some(evidence))?;
        assert_eq!(
            plan.spec.action_request()?.action_fingerprint()?,
            verified.spec.action_request()?.action_fingerprint()?
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires GCC, ldd and Linux Bubblewrap"]
    fn native_substituted_assembler_observation_replays_and_invalidates() -> Result<()> {
        use crate::build_runtime::wire::DependencyDecision;
        let fixture = CompilerPlanFixture::new()?;
        let temp = tempfile::tempdir_in(fixture.root.path())?;
        let cwd = temp.path().canonicalize()?;
        let source = r#"
void payload(void) {
    asm volatile (".pushsection .rodata\n.incbin \"blob%c0.bin\"\n.popsection" : : "i"(7));
}
"#;
        std::fs::write(cwd.join("input.c"), source)?;
        std::fs::write(cwd.join("blob7.bin"), b"original-asm-payload")?;
        let args = ["-c", "input.c", "-o", "input.o"].map(OsString::from);
        let environment = vec![("PATH".into(), "/usr/bin:/bin".into())];
        let prepare = || -> Result<CompilerPlan> {
            let hash = hash_test_invocation(
                &fixture.rt,
                &fixture.creator,
                Path::new("/usr/bin/gcc"),
                &cwd,
                &args,
                &environment,
                &fixture.config,
            )?;
            let (mut plan, _) =
                plan_fixture_compilation(hash, &cwd, &fixture.config, false, &fixture.digests)?;
            // A compiler may use its source directory as writable scratch.
            // That must not hide an undeclared caller input in that directory.
            plan.spec.scratch.insert(plan.spec.command.cwd.clone());
            plan.spec.validate()?;
            Ok(plan)
        };
        let initial = prepare()?;
        assert!(initial.spec.runtime_dependencies.observes());
        let policy = ExecutionPolicy {
            platform: initial.spec.platform,
            bubblewrap: "/usr/bin/bwrap".into(),
            scratch: fixture.root.path().to_owned(),
            timeout: Duration::from_secs(60),
            max_result_bytes: 64 * 1024 * 1024,
            compiler_cgroup: None,
        };
        let (captured, verified, receipts, discovery) =
            execute_observed_fixture_with_discovery(&initial, &fixture.store, &policy)?;
        assert!(
            receipts.len() >= 2,
            "substituted file should require a runtime extension"
        );
        let output = captured
            .successful_result()
            .context("assembler fixture failed")?;
        let mut object = Vec::new();
        let Artifact::File { blob, .. } =
            output.outputs.values().next().context("missing output")?
        else {
            anyhow::bail!("expected object file");
        };
        captured.open_blob(blob.id)?.read_to_end(&mut object)?;
        assert!(
            object
                .windows(b"original-asm-payload".len())
                .any(|bytes| bytes == b"original-asm-payload")
        );
        let record = cold_fixture_runtime_replay(discovery)?;
        verify_observed_prefixes(prepare()?, &verified, &record)?;
        let replay = |mut current: CompilerPlan| -> Result<CompilerPlan> {
            let DependencyDecision::Verified { evidence, .. } =
                current.replay_runtime(None, &record)?
            else {
                anyhow::bail!("final assembler receipt could not be replayed");
            };
            current.spec.resolve_dependencies(Some(evidence))?;
            Ok(current)
        };
        let key = verified.spec.action_request()?.action_fingerprint()?;
        let warm = replay(prepare()?)?;
        assert_eq!(key, warm.spec.action_request()?.action_fingerprint()?);
        // An independent fresh execution must produce the same identity,
        // not an identity salted by newly allocated compiler temp names.
        let (_, refreshed, _) = execute_observed_fixture(&prepare()?, &fixture.store, &policy)?;
        assert_eq!(key, refreshed.spec.action_request()?.action_fingerprint()?);

        std::fs::write(cwd.join("blob7.bin"), b"modified-asm-payload")?;
        let changed = prepare()?;
        assert_eq!(
            initial.spec.action_request()?.action_fingerprint()?,
            changed.spec.action_request()?.action_fingerprint()?
        );
        let actual = verify_revalidated_cold_preflight(&fixture, &initial, &record, &cwd, &policy)?;
        let changed = replay(prepare()?)?;
        let exact = actual.spec.action_request()?.action_fingerprint()?;
        assert_ne!(key, exact);
        assert_eq!(exact, changed.spec.action_request()?.action_fingerprint()?);
        Ok(())
    }

    fn assert_replayed_payload_reused(
        lookup: &[PreparedTree],
        preflight: &[PreparedTree],
    ) -> Result<()> {
        let payload = crate::build_runtime::BlobRef {
            id: ContentId::of(b"modified-asm-payload"),
            size: u64::try_from(b"modified-asm-payload".len())?,
        };
        let captured = lookup
            .iter()
            .find(|tree| tree.contains_blob(payload))
            .context("lookup did not capture the assembler payload")?;
        assert!(
            preflight
                .iter()
                .any(|tree| std::ptr::eq(tree.manifest(), captured.manifest()))
        );
        Ok(())
    }

    fn verify_revalidated_cold_preflight(
        fixture: &CompilerPlanFixture,
        initial: &CompilerPlan,
        record: &crate::build_runtime::wire::RuntimeReplay,
        cwd: &Path,
        policy: &ExecutionPolicy,
    ) -> Result<CompilerPlan> {
        use crate::build_runtime::wire::{DependencyDecision, DependencyDemand, DependencyRequest};
        // A successful lookup may be followed by failed historical alternatives,
        // and admission can wait for a competing producer while caller files change.
        let client = test_preparation(&fixture.config)?.client;
        let resolved = Arc::new(std::sync::Mutex::new(None));
        let mut resolve = client
            .dependency_resolver(initial, Arc::default(), &resolved)
            .context("missing runtime resolver")?;
        let (lookup, lookup_trees, _) = resolve(&DependencyDemand {
            sequence: 0,
            request: DependencyRequest::Replay(Box::new(record.clone())),
        })?;
        assert!(matches!(
            lookup.decision,
            DependencyDecision::Verified { .. }
        ));
        let (unchanged, prepared, _) = resolve(&DependencyDemand {
            sequence: 0,
            request: DependencyRequest::Preflight(None),
        })?;
        assert_eq!(
            unchanged.decision,
            DependencyDecision::Preflight { reuse: false }
        );
        assert_eq!(unchanged.root, lookup.root);
        // A real captured assembler payload must be reused, not prepared
        // a second time. Check the shared immutable manifest actually
        // delivered to preflight, rather than a synthetic call counter.
        assert_replayed_payload_reused(&lookup_trees, &prepared)?;
        let (lookup, _, _) = resolve(&DependencyDemand {
            sequence: 0,
            request: DependencyRequest::Replay(Box::new(record.clone())),
        })?;
        assert!(matches!(
            lookup.decision,
            DependencyDecision::Verified { .. }
        ));
        let mut invalid = Box::new(record.clone());
        invalid
            .seed
            .content
            .insert(TreePath::new(b"nonexistent-1416-replay-input".to_vec())?);
        let (rejected, _, _) = resolve(&DependencyDemand {
            sequence: 0,
            request: DependencyRequest::Replay(invalid),
        })?;
        assert!(matches!(rejected.decision, DependencyDecision::Retry));
        std::fs::write(cwd.join("blob7.bin"), b"replaced-asm-payload")?;
        let (preflight, trees, outputs) = resolve(&DependencyDemand {
            sequence: 0,
            request: DependencyRequest::Preflight(None),
        })?;
        assert!(matches!(
            preflight.decision,
            DependencyDecision::Preflight { reuse: false }
        ));
        assert!(outputs.is_empty());
        preflight.validate(
            &DependencyDemand {
                sequence: 0,
                request: DependencyRequest::Preflight(None),
            },
            &initial.spec.root,
            initial.spec.root.id,
            &BTreeMap::new(),
            &BTreeMap::new(),
            initial.spec.runtime_dependencies.observes(),
        )?;
        let mut seeded = initial.clone();
        seeded.spec.root = preflight.root;
        seeded.inputs.extend(trees);
        let (captured, actual, receipts) =
            execute_observed_fixture(&seeded, &fixture.store, policy)?;
        assert_eq!(receipts.len(), 1, "valid closure must execute only once");
        assert!(!captured.incremental_seed_used());
        let Artifact::File { blob, .. } = captured
            .successful_result()
            .context("missing seeded result")?
            .outputs
            .values()
            .next()
            .context("missing seeded object")?
        else {
            anyhow::bail!("expected seeded object file");
        };
        let mut object = Vec::new();
        captured.open_blob(blob.id)?.read_to_end(&mut object)?;
        assert!(
            object
                .windows(b"replaced-asm-payload".len())
                .any(|bytes| bytes == b"replaced-asm-payload")
        );
        Ok(actual)
    }

    /// Manual qualification of an external compiler invocation without
    /// checking private projects or toolchain assets into this repository.
    /// Run the compiled libtest executable from a fixture directory
    /// containing native-invocation.json. No compiler result is imported,
    /// and no local reference code generation or test daemon is needed.
    #[test]
    #[ignore = "manual recorded compiler invocation; run from its fixture directory"]
    fn native_recorded_compiler_invocation() -> Result<()> {
        #[derive(serde::Deserialize)]
        struct Invocation {
            executable: PathBuf,
            cwd: PathBuf,
            arguments: Vec<String>,
            environment: Vec<(String, String)>,
        }
        let invocation: Invocation =
            serde_json::from_slice(&std::fs::read("native-invocation.json")?)?;
        let args = invocation
            .arguments
            .into_iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        let environment = invocation
            .environment
            .into_iter()
            .map(|(key, value)| (key.into(), value.into()))
            .collect::<Vec<_>>();
        let fixture = CompilerPlanFixture::new()?;
        let hashed = hash_test_invocation(
            &fixture.rt,
            &fixture.creator,
            &invocation.executable,
            &invocation.cwd,
            &args,
            &environment,
            &fixture.config,
        )?;
        let (plan, _) = plan_fixture_compilation(
            hashed,
            &invocation.cwd,
            &fixture.config,
            false,
            &fixture.digests,
        )?;
        if plan.spec.runtime_dependencies.observes() {
            let policy = ExecutionPolicy {
                platform: plan.spec.platform,
                bubblewrap: "/usr/bin/bwrap".into(),
                scratch: fixture.root.path().to_owned(),
                timeout: Duration::from_secs(120),
                max_result_bytes: 64 * 1024 * 1024,
                compiler_cgroup: None,
            };
            let (result, completed, receipts) =
                execute_observed_fixture(&plan, &fixture.store, &policy)?;
            let manifest = result
                .successful_result()
                .context("recorded invocation failed")?;
            completed.spec.validate_result(manifest, None)?;
            eprintln!(
                "runtime attempts: {}; verified action: {:?}",
                receipts.len(),
                completed.spec.action_request()?.action_fingerprint()?
            );
            eprintln!("outputs: {:?}", manifest.outputs);
        } else {
            let result = execute_fixture_plan(&plan, &fixture.store, fixture.root.path())?;
            eprintln!(
                "static action: {:?}",
                plan.spec.action_request()?.action_fingerprint()?
            );
            eprintln!(
                "outputs: {:?}",
                result
                    .successful_result()
                    .context("recorded invocation failed")?
                    .outputs
            );
        }
        Ok(())
    }

    fn fixture_rustc() -> Result<PathBuf> {
        let sysroot = process::Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()?;
        ensure!(sysroot.status.success(), "rustc sysroot lookup failed");
        Ok(PathBuf::from(String::from_utf8(sysroot.stdout)?.trim()).join("bin/rustc"))
    }

    #[test]
    #[ignore = "requires nightly Rust, native archive tools and Linux Bubblewrap"]
    fn native_rust_compiler_plans() -> Result<()> {
        let _ = env_logger::builder()
            .is_test(true)
            .filter_module("sccache::compiler::native", log::LevelFilter::Debug)
            .try_init();
        let rustc = fixture_rustc()?;
        let fixture = CompilerPlanFixture::new()?;
        for (name, split_link) in [("completed rlib", false), ("split-linked bin", true)] {
            let start = std::time::Instant::now();
            verify_rust_compiler_plan(&fixture, &rustc, split_link).context(name)?;
            eprintln!("compiler plan {name}: {:.2?}", start.elapsed());
        }
        let start = std::time::Instant::now();
        verify_rust_compiler_plan_static_archive(&fixture, &rustc).context("static archive")?;
        eprintln!("compiler plan static archive: {:.2?}", start.elapsed());
        Ok(())
    }

    #[test]
    #[ignore = "requires nightly Rust and Linux Bubblewrap"]
    fn native_rust_incremental_reuses_only_validated_work_products() -> Result<()> {
        verify_native_incremental(false)
    }

    #[test]
    #[ignore = "requires nightly Rust and Linux Bubblewrap"]
    fn native_rust_incremental_split_link_preserves_generated_outputs() -> Result<()> {
        verify_native_incremental(true)
    }

    #[test]
    #[ignore = "requires nightly Rust and Linux Bubblewrap"]
    fn native_runtime_loader_bootstrap_executes_once() -> Result<()> {
        let rustc = fixture_rustc()?;
        let fixture = CompilerPlanFixture::new()?;
        let cwd = tempfile::tempdir_in(fixture.root.path())?;
        let cwd = cwd.path().canonicalize()?;
        std::fs::create_dir(cwd.join("build"))?;
        let args = incremental_fixture_arguments(false);
        let environment = vec![("PATH".into(), "/usr/bin:/bin".into())];
        let source = r#"
core::arch::global_asm!(".pushsection .sccache_payload,\"a\"\n.byte 1\n.popsection");
pub fn value() -> u32 { 42 }
"#;
        let (plan, _) =
            incremental_fixture_plan(&fixture, &cwd, &rustc, &args, &environment, source, false)?;
        assert!(
            plan.runtime_bootstrap
                .contains(Path::new("/etc/ld.so.cache"))
        );
        let policy = ExecutionPolicy {
            platform: plan.spec.platform,
            bubblewrap: "/usr/bin/bwrap".into(),
            scratch: cwd,
            timeout: Duration::from_secs(120),
            max_result_bytes: 64 << 20,
            compiler_cgroup: None,
        };
        let mut unseeded = plan.clone();
        unseeded.runtime_bootstrap.clear();
        let (old, old_plan, old_receipts) =
            execute_observed_fixture(&unseeded, &fixture.store, &policy)?;
        let unused = fixture
            .root
            .path()
            .canonicalize()?
            .join("unobserved-runtime-input");
        std::fs::write(&unused, b"speculative input")?;
        let unused_path = TreePath::new(unused.as_os_str().as_encoded_bytes()[1..].to_vec())?;
        let mut speculative = plan.clone();
        runtime_dependencies::restore_seed(
            &mut speculative,
            None,
            &crate::build_runtime::wire::RuntimeSeed {
                content: BTreeSet::from([unused_path.clone()]),
                ..Default::default()
            },
        )?;
        let (new, new_plan, new_receipts, discovery) =
            execute_observed_fixture_with_discovery(&speculative, &fixture.store, &policy)?;
        assert!(
            old_receipts.len() > 1,
            "baseline did not reproduce loader retries"
        );
        assert_eq!(
            new_receipts.len(),
            1,
            "unused speculative input caused a compiler retry"
        );
        let replay = cold_fixture_runtime_replay(discovery)?;
        assert!(!replay.seed.content.contains(&unused_path));
        std::fs::remove_file(unused)?;
        verify_observed_prefixes(plan, &new_plan, &replay)?;
        assert_eq!(
            old.successful_result()
                .context("missing baseline result")?
                .outputs,
            new.successful_result()
                .context("missing preflight result")?
                .outputs,
        );
        assert_eq!(
            old_plan.spec.action_request()?.action_fingerprint()?,
            new_plan.spec.action_request()?.action_fingerprint()?,
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires nightly Rust and Linux Bubblewrap"]
    fn native_runtime_incremental_external_input_mutation() -> Result<()> {
        verify_runtime_incremental_input_mutation(false)
    }

    #[test]
    #[ignore = "requires nightly Rust and Linux Bubblewrap"]
    fn native_runtime_incremental_dual_role_input_mutation() -> Result<()> {
        verify_runtime_incremental_input_mutation(true)
    }

    #[test]
    #[ignore = "requires nightly Rust and Linux Bubblewrap"]
    fn native_observed_rust_cross_edit_reuses_verified_work_products() -> Result<()> {
        let rustc = fixture_rustc()?;
        let fixture = CompilerPlanFixture::new()?;
        let cwd = tempfile::tempdir_in(fixture.root.path())?;
        let cwd = cwd.path().canonicalize()?;
        std::fs::create_dir(cwd.join("build"))?;
        std::fs::write(cwd.join("payload.bin"), b"initial-incremental-assembly")?;
        std::fs::write(
            cwd.join("stable.rs"),
            b"#[inline(never)] pub fn stable() -> u32 { 17 }\n",
        )?;
        let source = r#"
core::arch::global_asm!(concat!(".pushsection .sccache_payload,\"a\"\n", ".incbin \"payload.bin\"\n", ".popsection"));
pub mod changed;
pub mod stable;
"#;
        let mut args = incremental_fixture_arguments(false).to_vec();
        args.extend(["-Zquery-dep-graph", "-Zprint-mono-items", "-Clto=off"].map(OsString::from));
        let environment = vec![("PATH".into(), "/usr/bin:/bin".into())];
        let plan = |value: u32| -> Result<CompilerPlan> {
            std::fs::write(
                cwd.join("changed.rs"),
                format!("#[inline(never)] pub fn changed() -> u32 {{ {value} }}\n"),
            )?;
            let (plan, _) = incremental_fixture_plan(
                &fixture,
                &cwd,
                &rustc,
                &args,
                &environment,
                source,
                false,
            )?;
            Ok(plan)
        };
        let first = plan(42)?;
        let policy = ExecutionPolicy {
            platform: first.spec.platform,
            bubblewrap: "/usr/bin/bwrap".into(),
            scratch: cwd.clone(),
            timeout: Duration::from_secs(120),
            max_result_bytes: 64 << 20,
            compiler_cgroup: None,
        };
        let (mut original, original_plan, _) =
            execute_observed_fixture(&first, &fixture.store, &policy)?;
        let original_key = original_plan.spec.action_request()?.action_fingerprint()?;
        fixture
            .rt
            .block_on(original.retain_incremental(
                &fixture.store,
                Duration::from_secs(60),
                Vec::new(),
            ))?
            .context("missing original retained work products")?;
        let cold_dir = tempfile::tempdir_in(fixture.root.path())?;
        let cold_store = NativeStore::open(&cold_dir.path().join("store"))?;
        for value in [43, 456, 42] {
            let next = plan(value)?;
            let (cold, cold_plan, _) = execute_observed_fixture(&next, &cold_store, &policy)?;
            let (mut warm, warm_plan, receipts) =
                execute_observed_fixture(&next, &fixture.store, &policy)?;
            assert_observed_warm_reuse(value, &cold, &warm, &receipts)?;
            let warm_key = warm_plan.spec.action_request()?.action_fingerprint()?;
            assert_eq!(
                warm_key,
                cold_plan.spec.action_request()?.action_fingerprint()?
            );
            assert_eq!(warm_key == original_key, value == 42);
            assert_eq!(
                warm.successful_result()
                    .context("missing warm result")?
                    .outputs,
                cold.successful_result()
                    .context("missing cold result")?
                    .outputs
            );
            check_incremental_assembly_payload(&warm, b"initial-incremental-assembly")?;
            fixture
                .rt
                .block_on(warm.retain_incremental(
                    &fixture.store,
                    Duration::from_secs(60),
                    Vec::new(),
                ))?
                .context("missing retained warm successor")?;
            assert_observed_replay_key(next, &fixture.store, &warm_plan)?;
        }
        Ok(())
    }

    fn assert_observed_warm_reuse(
        value: u32,
        cold: &crate::build_runtime::CapturedExecution,
        warm: &crate::build_runtime::CapturedExecution,
        receipts: &[crate::build_runtime::runtime_receipt::RuntimeReceipt],
    ) -> Result<()> {
        ensure!(
            warm.incremental_seed_used(),
            "source-only edit did not restore retained work products: {value}"
        );
        ensure!(
            receipts
                .last()
                .is_some_and(|receipt| receipt.incremental_guard.is_some()),
            "warm attempt not approved"
        );
        check_observed_codegen_reuse(warm)?;
        assert!(!cold.incremental_seed_used());
        eprintln!(
            "edit {value}: cold {:?}; warm {:?}",
            cold.timings(),
            warm.timings()
        );
        Ok(())
    }

    fn assert_observed_replay_key(
        mut replayed: CompilerPlan,
        store: &NativeStore,
        warm_plan: &CompilerPlan,
    ) -> Result<()> {
        let seed =
            crate::build_runtime::ObservedIncrementalSeed::select(&replayed.spec, store, 64 << 20)?
                .context("missing warm replay")?;
        let crate::build_runtime::wire::DependencyDecision::Verified { evidence, .. } =
            replayed.replay_runtime(None, &seed.proof().replay)?
        else {
            anyhow::bail!("retained replay does not verify current source");
        };
        replayed.spec.resolve_dependencies(Some(evidence))?;
        assert_eq!(
            warm_plan.spec.action_request()?.action_fingerprint()?,
            replayed.spec.action_request()?.action_fingerprint()?
        );
        Ok(())
    }

    fn check_observed_codegen_reuse(warm: &crate::build_runtime::CapturedExecution) -> Result<()> {
        let mut decisions = String::new();
        warm.open_blob(
            warm.diagnostics()
                .0
                .context("missing codegen decisions")?
                .id,
        )?
        .read_to_string(&mut decisions)?;
        ensure!(
            decisions
                .lines()
                .any(|line| line.starts_with("CGU_REUSE ") && line.ends_with(" PostLto")),
            "no rustc work product reuse: {decisions}"
        );
        ensure!(
            decisions
                .lines()
                .any(|line| line.starts_with("CGU_REUSE ") && line.ends_with(" No")),
            "no rustc recompilation: {decisions}"
        );
        Ok(())
    }

    fn check_incremental_assembly_payload(
        result: &crate::build_runtime::CapturedExecution,
        expected: &[u8],
    ) -> Result<()> {
        use object::{Object, ObjectSection};
        let manifest = result
            .successful_result()
            .context("missing incremental archive")?;
        for output in manifest.outputs.values() {
            if let Artifact::File { blob, .. } = output {
                let mut bytes = Vec::new();
                result.open_blob(blob.id)?.read_to_end(&mut bytes)?;
                // Inspect the assembler-produced section, not the Rust
                // include_bytes! copy of the same payload.
                let Ok(archive) = object::read::archive::ArchiveFile::parse(bytes.as_slice())
                else {
                    continue;
                };
                for member in archive.members() {
                    let member = member?;
                    let Ok(object) = object::File::parse(member.data(bytes.as_slice())?) else {
                        continue;
                    };
                    if let Some(section) = object.section_by_name(".sccache_payload") {
                        assert_eq!(section.data()?, expected, "stale assembler work product");
                        return Ok(());
                    }
                }
            }
        }
        anyhow::bail!("incremental output omitted the actual assembly payload")
    }

    fn verify_warm_incremental_successors(
        fixture: &CompilerPlanFixture,
        first: &CompilerPlan,
        policy: &ExecutionPolicy,
        baseline: &crate::build_runtime::CapturedExecution,
        cold_plan: &CompilerPlan,
    ) -> Result<()> {
        let select = || {
            crate::build_runtime::ObservedIncrementalSeed::select(
                &first.spec,
                &fixture.store,
                64 << 20,
            )?
            .context("missing retained session proof")
        };
        let cold_proof = select()?.proof().clone();
        let fingerprint = |plan: &CompilerPlan| plan.spec.action_request()?.action_fingerprint();
        let cold_key = fingerprint(cold_plan)?;
        // Execute and retain two successive warm sessions. Neither may lose
        // the actual external assembly dependency or change result identity.
        for _ in 0..2 {
            let (mut unchanged, warm_plan, receipts) =
                execute_observed_fixture(first, &fixture.store, policy)?;
            assert!(
                unchanged.incremental_seed_used(),
                "unchanged external inputs must permit seed reuse"
            );
            assert!(
                receipts
                    .last()
                    .is_some_and(|receipt| receipt.incremental_guard.is_some())
            );
            check_incremental_assembly_payload(&unchanged, b"initial-incremental-assembly")?;
            assert_eq!(cold_key, fingerprint(&warm_plan)?);
            assert_eq!(
                baseline.successful_result(),
                unchanged.successful_result(),
                "warm result differs from the cold reference"
            );
            fixture
                .rt
                .block_on(unchanged.retain_incremental(
                    &fixture.store,
                    Duration::from_secs(60),
                    Vec::new(),
                ))?
                .context("missing retained warm successor")?;
            assert_eq!(
                select()?.proof(),
                &cold_proof,
                "warm session must retain the complete cold proof"
            );
        }
        Ok(())
    }

    fn assert_unverified_preflight_isolation(
        plan: &CompilerPlan,
        proof: &crate::build_runtime::wire::IncrementalProof,
    ) -> Result<()> {
        use crate::build_runtime::wire::DependencyDecision;
        let mut expected = plan.clone();
        expected.preflight_runtime(None, None, None, None)?;
        let mut candidate = plan.clone();
        assert_eq!(
            candidate.preflight_runtime(None, Some(proof), Some(&proof.replay), None)?,
            DependencyDecision::Preflight { reuse: false }
        );
        assert_eq!(candidate.spec, expected.spec);
        assert!(
            candidate
                .inputs
                .iter()
                .map(PreparedTree::id)
                .eq(expected.inputs.iter().map(PreparedTree::id))
        );
        assert_eq!(
            candidate.runtime_link_contexts,
            expected.runtime_link_contexts
        );
        assert_eq!(
            candidate.runtime_link_required,
            expected.runtime_link_required
        );
        assert_eq!(candidate.live_companions, expected.live_companions);
        assert_eq!(candidate.destinations, expected.destinations);
        assert!(candidate.retained_runtime.is_none());
        Ok(())
    }

    fn assert_cold_replay_preference(
        plan: &CompilerPlan,
        proof: &crate::build_runtime::wire::IncrementalProof,
        replay: Option<&crate::build_runtime::wire::RuntimeReplay>,
        expected: &crate::build_runtime::ExecutionRoot,
    ) -> Result<()> {
        use crate::build_runtime::wire::DependencyDecision;
        let mut candidate = plan.clone();
        assert_eq!(
            candidate.preflight_runtime(None, Some(proof), replay, None)?,
            DependencyDecision::Preflight { reuse: false }
        );
        // Re-observation can partition the same physical namespace into
        // different content and membership layers. Compare the resolved root
        // identity, not its particular construction recipe, while requiring
        // every other execution field to remain exactly as declared.
        assert_eq!(candidate.spec.root.id, expected.id);
        candidate.spec.validate()?;
        let mut expected_spec = plan.spec.clone();
        expected_spec.root = candidate.spec.root.clone();
        assert_eq!(candidate.spec, expected_spec);
        assert_eq!(candidate.runtime_link_contexts, plan.runtime_link_contexts);
        assert_eq!(candidate.runtime_link_required, plan.runtime_link_required);
        assert_eq!(candidate.live_companions, plan.live_companions);
        assert_eq!(candidate.destinations, plan.destinations);
        assert!(candidate.retained_runtime.is_none());
        Ok(())
    }

    /// Drive the actual origin continuation and one real worker compiler
    /// attempt. No exact-result discovery receipt is delivered at any point.
    #[expect(
        clippy::too_many_lines,
        reason = "exercise one complete cold execution and origin continuation"
    )]
    fn execute_guard_mismatch_cold(
        fixture: &CompilerPlanFixture,
        plan: &CompilerPlan,
        proof: &crate::build_runtime::wire::IncrementalProof,
        policy: &ExecutionPolicy,
    ) -> Result<(crate::build_runtime::CapturedExecution, CompilerPlan)> {
        use crate::build_runtime::{
            ObservationAttempt, execute_observed,
            wire::{DependencyDecision, DependencyDemand, DependencyRequest},
        };
        let client = test_preparation(&fixture.config)?.client;
        let resolved = Arc::new(std::sync::Mutex::new(None));
        let mut resolve = client
            .dependency_resolver(plan, Arc::default(), &resolved)
            .context("missing runtime resolver")?;
        let demand = DependencyDemand {
            sequence: 0,
            request: DependencyRequest::Preflight(Some(Box::new(proof.clone()))),
        };
        let started = std::time::Instant::now();
        let (resolution, trees, outputs) = resolve(&demand)?;
        let preflight_elapsed = started.elapsed();
        assert_eq!(
            resolution.decision,
            DependencyDecision::Preflight { reuse: false }
        );
        assert_ne!(resolution.root.id, plan.spec.root.id);
        assert!(!trees.is_empty());
        assert!(outputs.is_empty());
        assert!(
            resolved
                .lock()
                .map_err(|_| anyhow::anyhow!("resolved cold plan mutex poisoned"))?
                .is_none()
        );
        resolution.validate(
            &demand,
            &plan.spec.root,
            plan.spec.root.id,
            &plan.live_companions,
            &plan.live_companions,
            true,
        )?;
        let mut spec = plan.spec.clone();
        spec.root = resolution.root;
        let active = spec.input_trees();
        let leases = plan
            .inputs
            .iter()
            .chain(&trees)
            .filter(|tree| active.contains(&tree.id()))
            .map(|tree| tree.import(&fixture.store).map(Arc::new))
            .collect::<Result<Vec<_>>>()?;
        let mut runtime_requests = 0;
        let started = std::time::Instant::now();
        let result = execute_observed(
            &spec,
            &fixture.store,
            policy,
            &leases,
            || Ok(()),
            |_| {},
            ObservationAttempt {
                early: None,
                approve_early: None,
                incremental_seed: None,
                metadata_limit: 64 << 20,
                linker: None,
                approve: &mut |_, receipt, _| {
                    assert!(receipt.incremental_guard.is_none());
                    runtime_requests += 1;
                    let demand = DependencyDemand {
                        sequence: runtime_requests,
                        request: DependencyRequest::Runtime(Box::new(receipt)),
                    };
                    let (resolution, _, _) = resolve(&demand)?;
                    resolution.validate(
                        &demand,
                        &spec.root,
                        spec.root.id,
                        &plan.live_companions,
                        &plan.live_companions,
                        true,
                    )?;
                    let DependencyDecision::Verified {
                        incremental_guard, ..
                    } = resolution.decision
                    else {
                        anyhow::bail!(
                            "verified cold closure must execute once: {:?}",
                            resolution.decision
                        );
                    };
                    Ok(Some(incremental_guard))
                },
            },
        )?
        .context("missing approved cold result")?;
        assert_eq!(runtime_requests, 1);
        assert!(!result.incremental_seed_used());
        let complete = resolved
            .lock()
            .map_err(|_| anyhow::anyhow!("resolved cold plan mutex poisoned"))?
            .take()
            .context("missing resolved cold plan")?;
        assert!(complete.retained_runtime.is_none());
        eprintln!(
            "guard mismatch: one retained preflight replay ({preflight_elapsed:?}), zero discovery replays, {runtime_requests} runtime request ({:?}); compiler {:?}",
            started.elapsed(),
            result.timings()
        );
        Ok((result, complete))
    }

    fn verify_runtime_incremental_input_mutation(dual_role: bool) -> Result<()> {
        let _ = env_logger::builder()
            .is_test(true)
            .filter_module("sccache::compiler::native", log::LevelFilter::Debug)
            .filter_module("sccache_build::execution", log::LevelFilter::Debug)
            .try_init();
        let rustc = fixture_rustc()?;
        let fixture = CompilerPlanFixture::new()?;
        let cwd = tempfile::tempdir_in(fixture.root.path())?;
        let cwd = cwd.path().canonicalize()?;
        std::fs::create_dir(cwd.join("build"))?;
        let payload = cwd.join("payload.bin");
        let args = incremental_fixture_arguments(false);
        let environment = vec![("PATH".into(), "/usr/bin:/bin".into())];
        let source = r#"
core::arch::global_asm!(concat!(".pushsection .sccache_payload,\"a\"\n", ".incbin \"payload.bin\"\n", ".popsection"));
pub fn value() -> u32 { 42 }
"#;
        let source = if dual_role {
            format!("{source}\npub static FRONTEND: &[u8] = include_bytes!(\"payload.bin\");\n")
        } else {
            source.to_owned()
        };
        let plan = |source: &str| {
            incremental_fixture_plan(&fixture, &cwd, &rustc, &args, &environment, source, false)
                .map(|(plan, _)| plan)
        };
        std::fs::write(&payload, b"initial-incremental-assembly")?;
        let first = plan(&source)?;
        let policy = ExecutionPolicy {
            platform: first.spec.platform,
            bubblewrap: "/usr/bin/bwrap".into(),
            scratch: cwd.clone(),
            timeout: Duration::from_secs(60),
            max_result_bytes: 64 * 1024 * 1024,
            compiler_cgroup: None,
        };
        let (mut baseline, cold_plan, _) =
            execute_observed_fixture(&first, &fixture.store, &policy)?;
        check_incremental_assembly_payload(&baseline, b"initial-incremental-assembly")?;
        fixture
            .rt
            .block_on(baseline.retain_incremental(
                &fixture.store,
                Duration::from_secs(60),
                Vec::new(),
            ))?
            .context("missing retained incremental successor")?;

        verify_warm_incremental_successors(&fixture, &first, &policy, &baseline, &cold_plan)?;
        verify_runtime_mutation_cases(
            &fixture, &policy, &first, &cold_plan, plan, &source, dual_role,
        )
    }

    fn verify_runtime_mutation_cases(
        fixture: &CompilerPlanFixture,
        policy: &ExecutionPolicy,
        first: &CompilerPlan,
        cold_plan: &CompilerPlan,
        plan: impl Fn(&str) -> Result<CompilerPlan>,
        source: &str,
        dual_role: bool,
    ) -> Result<()> {
        let payload = policy.scratch.join("payload.bin");
        std::fs::write(&payload, b"changed-incremental-assembly")?;
        let proof = crate::build_runtime::ObservedIncrementalSeed::select(
            &first.spec,
            &fixture.store,
            64 << 20,
        )?
        .context("missing retained proof")?
        .proof()
        .clone();
        let fingerprint = |plan: &CompilerPlan| plan.spec.action_request()?.action_fingerprint();
        let initial_key = fingerprint(first)?;
        let original_exact = fingerprint(cold_plan)?;
        // Runtime-only byte changes need not change the provisional key.
        // A simultaneous Rust source edit does, without changing the family.
        let edited = source.replace("{ 42 }", "{ 43 }");
        let cases = if dual_role {
            vec![source]
        } else {
            vec![source, edited.as_str()]
        };
        let reference_dir = tempfile::tempdir_in(fixture.root.path())?;
        let reference_store = NativeStore::open(&reference_dir.path().join("store"))?;
        for (index, source) in cases.into_iter().enumerate() {
            let second = plan(source)?;
            assert_eq!(
                first.spec.rust_incremental_family()?,
                second.spec.rust_incremental_family()?
            );
            assert_eq!(
                fingerprint(&second)? == initial_key,
                !dual_role && index == 0
            );
            // Make the proof fail after reconstructing the seed, not just
            // during input discovery. Its additional mount is not authorized.
            let mut invalid = proof.clone();
            let mount = invalid
                .replay
                .receipt
                .private_mounts
                .values()
                .next()
                .context("missing retained private mount")?
                .clone();
            invalid.replay.receipt.private_mounts.insert(
                BuildPath::new(b"/sccache-1432-unauthorized-mount".to_vec())?,
                mount,
            );
            assert_unverified_preflight_isolation(&second, &invalid)?;
            let (result, complete) = if dual_role {
                let (result, complete, _) =
                    execute_observed_fixture(&second, &fixture.store, policy)?;
                (result, complete)
            } else {
                execute_guard_mismatch_cold(fixture, &second, &proof, policy)?
            };
            check_incremental_assembly_payload(&result, b"changed-incremental-assembly")?;
            if !dual_role && index == 0 {
                // Both copies of an identical verified receipt must give the
                // same cold seed. A failed distinct alternative cannot erase it.
                assert_cold_replay_preference(
                    &second,
                    &proof,
                    Some(&proof.replay),
                    &complete.spec.root,
                )?;
                assert_cold_replay_preference(
                    &second,
                    &proof,
                    Some(&invalid.replay),
                    &complete.spec.root,
                )?;
            }
            let started = std::time::Instant::now();
            let (reference, reference_plan, reference_receipts) =
                execute_observed_fixture(&second, &reference_store, policy)?;
            assert_eq!(result.successful_result(), reference.successful_result());
            let exact = fingerprint(&complete)?;
            assert_ne!(exact, original_exact);
            assert_eq!(exact, fingerprint(&reference_plan)?);
            eprintln!(
                "independent cold reference (dual role {dual_role}, edit {index}): {} attempt(s), {:?}",
                reference_receipts.len(),
                started.elapsed()
            );
        }
        if !dual_role {
            verify_changed_runtime_selection(
                fixture,
                policy,
                &plan,
                &reference_store,
                &proof,
                source,
                &payload,
            )?;
        }
        Ok(())
    }

    fn verify_changed_runtime_selection(
        fixture: &CompilerPlanFixture,
        policy: &ExecutionPolicy,
        plan: impl Fn(&str) -> Result<CompilerPlan>,
        reference_store: &NativeStore,
        proof: &crate::build_runtime::wire::IncrementalProof,
        source: &str,
        payload: &std::path::Path,
    ) -> Result<()> {
        let fingerprint = |plan: &CompilerPlan| plan.spec.action_request()?.action_fingerprint();
        // Different current selection: the old path can still exist and
        // verify, but a discovery receipt scoped to this source is better.
        std::fs::write(
            policy.scratch.join("replacement.bin"),
            b"replacement-assembly",
        )?;
        let changed_selection = plan(&source.replace("payload.bin", "replacement.bin"))?;
        let (reference, reference_plan, _, discovery) =
            execute_observed_fixture_with_discovery(&changed_selection, reference_store, policy)?;
        let discovery = cold_fixture_runtime_replay(discovery)?;
        let (result, complete, receipts) =
            execute_observed_fixture(&changed_selection, &fixture.store, policy)?;
        assert!(!result.incremental_seed_used());
        assert!(
            receipts
                .iter()
                .all(|receipt| receipt.incremental_guard.is_none())
        );
        check_incremental_assembly_payload(&result, b"replacement-assembly")?;
        assert_eq!(fingerprint(&complete)?, fingerprint(&reference_plan)?);
        assert_eq!(result.successful_result(), reference.successful_result());
        assert_cold_replay_preference(
            &changed_selection,
            proof,
            Some(&discovery),
            &reference_plan.spec.root,
        )?;

        // The actual retained file disappears. Its proof must remain
        // isolated, and actual observation still finds the replacement.
        std::fs::remove_file(payload)?;
        let changed_selection = plan(&source.replace("payload.bin", "replacement.bin"))?;
        assert_unverified_preflight_isolation(&changed_selection, proof)?;
        let (result, _, receipts) =
            execute_observed_fixture(&changed_selection, &fixture.store, policy)?;
        assert!(!result.incremental_seed_used());
        assert!(
            receipts
                .iter()
                .all(|receipt| receipt.incremental_guard.is_none())
        );
        check_incremental_assembly_payload(&result, b"replacement-assembly")?;
        Ok(())
    }

    fn incremental_fixture_arguments(split_link: bool) -> [OsString; 8] {
        [
            "--crate-name=input",
            if split_link {
                "--crate-type=bin"
            } else {
                "--crate-type=rlib"
            },
            "--edition=2024",
            "--emit=link,dep-info",
            "--out-dir=build",
            "-Ccodegen-units=16",
            "-Cincremental=caller-state",
            "input.rs",
        ]
        .map(OsString::from)
    }

    fn verify_native_incremental(split_link: bool) -> Result<()> {
        let rustc = fixture_rustc()?;
        let fixture = CompilerPlanFixture::new()?;
        let cwd = tempfile::tempdir_in(fixture.root.path())?;
        let cwd = cwd.path().canonicalize()?;
        std::fs::create_dir(cwd.join("build"))?;
        let args = incremental_fixture_arguments(split_link);
        let environment = vec![("PATH".into(), "/usr/bin:/bin".into())];
        let plan = |value: u32| {
            let main = if split_link {
                "fn main() { println!(\"{}\", value()); }"
            } else {
                ""
            };
            incremental_fixture_plan(
                &fixture,
                &cwd,
                &rustc,
                &args,
                &environment,
                &format!(
                    "pub fn value() -> u32 {{ {value} }} pub fn other() -> u32 {{ 17 }} {main}"
                ),
                split_link,
            )
        };
        let (first, _) = plan(42)?;
        let mut baseline = execute_fixture_plan(&first, &fixture.store, &cwd)?;
        fixture
            .rt
            .block_on(baseline.retain_incremental(
                &fixture.store,
                Duration::from_secs(60),
                Vec::new(),
            ))?
            .context("missing retained incremental successor")?;
        let unchanged = execute_fixture_plan(&first, &fixture.store, &cwd)?;
        assert!(unchanged.incremental_seed_used());
        if !split_link {
            assert_eq!(unchanged.successful_result(), baseline.successful_result());
        }
        let (second, warm_link) = plan(43)?;
        assert_ne!(
            first.spec.action_request()?.action_fingerprint()?,
            second.spec.action_request()?.action_fingerprint()?
        );
        assert_eq!(
            first.spec.rust_incremental_family()?,
            second.spec.rust_incremental_family()?
        );
        assert!(first.spec.rust_incremental_family()?.is_some());
        let (warm, warm_key) = execute_fixture_plan_with_key(&second, &fixture.store, &cwd)?;
        assert!(
            warm.incremental_seed_used(),
            "a source edit discarded native incremental state"
        );
        let cold_store = NativeStore::open(&fixture.root.path().join("cold-reference-store"))?;
        let (cold, cold_key) = execute_fixture_plan_with_key(&second, &cold_store, &cwd)?;
        assert!(!cold.incremental_seed_used());
        assert_eq!(
            warm_key, cold_key,
            "equivalent codegen actions have different verified identities"
        );
        if split_link {
            let (cold_plan, cold_link) = plan(43)?;
            verify_incremental_link(
                &fixture,
                &cwd,
                (
                    &second,
                    &warm_link.context("missing warm link plan")?,
                    &warm,
                    warm_key,
                ),
                (
                    &cold_plan,
                    &cold_link.context("missing cold link plan")?,
                    &cold,
                    cold_key,
                ),
                &cold_store,
            )?;
        } else {
            assert_eq!(
                warm.successful_result(),
                cold.successful_result(),
                "seeded rustc changed the result"
            );
        }
        assert_ne!(
            warm.successful_result(),
            baseline.successful_result(),
            "changed source was not recompiled"
        );
        assert!(
            !cwd.join("caller-state").exists(),
            "caller session directory was written"
        );
        Ok(())
    }

    fn verify_incremental_link(
        fixture: &CompilerPlanFixture,
        cwd: &Path,
        warm: (
            &CompilerPlan,
            &NativeLink,
            &crate::build_runtime::CapturedExecution,
            crate::build_runtime::ActionKey,
        ),
        cold: (
            &CompilerPlan,
            &NativeLink,
            &crate::build_runtime::CapturedExecution,
            crate::build_runtime::ActionKey,
        ),
        cold_store: &NativeStore,
    ) -> Result<()> {
        let warm_linked = verify_fixture_link(
            warm.1,
            warm.0,
            &fixture.store,
            (warm.2, warm.3),
            cwd,
            "input.rs",
            false,
        )?;
        let cold_linked = verify_fixture_link(
            cold.1,
            cold.0,
            cold_store,
            (cold.2, cold.3),
            cwd,
            "input.rs",
            false,
        )?;
        assert_eq!(
            warm_linked
                .outputs
                .iter()
                .map(|(path, bytes)| (path, ContentId::of(bytes)))
                .collect::<BTreeMap<_, _>>(),
            cold_linked
                .outputs
                .iter()
                .map(|(path, bytes)| (path, ContentId::of(bytes)))
                .collect::<BTreeMap<_, _>>(),
            "seeded link changed final output"
        );
        let fingerprint = |plan: &CompilerPlan| plan.spec.action_request()?.action_fingerprint();
        assert_eq!(
            fingerprint(&warm_linked.provisional)?,
            fingerprint(&cold_linked.provisional)?
        );
        let native = test_preparation(&config()?)?;
        let mut candidate = cold_linked.provisional.clone();
        let (decision, snapshot) =
            candidate.replay_working_runtime_captured(&native, &warm_linked.replay, true)?;
        let crate::build_runtime::wire::DependencyDecision::Verified { evidence, .. } = decision
        else {
            anyhow::bail!("independent codegen tree could not reuse link result");
        };
        let snapshot = snapshot.context("verified working replay lost external seed")?;
        let mut seeded = cold_linked.provisional.clone();
        let working = |plan: &CompilerPlan| {
            plan.spec
                .root
                .recipe
                .layers
                .iter()
                .filter(|layer| {
                    layer
                        .destination
                        .as_ref()
                        .is_some_and(|path| plan.spec.working_inputs.contains(path))
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        let original = working(&seeded);
        // Current link coordinates may differ from the historical
        // linker invocation, but no seed application may replace the
        // actual producer's declared working trees.
        assert!(
            snapshot.seed_cold(&mut seeded),
            "current working producer must accept unchanged external seed"
        );
        assert_eq!(working(&seeded), original);
        candidate.spec.resolve_dependencies(Some(evidence))?;
        verify_fixture_replay_identity(&candidate, &warm_linked.verified)?;
        let mut changed = cold_linked.provisional;
        changed.spec.working_producer = Some(crate::build_runtime::ActionKey([0; 32]));
        assert!(
            changed
                .replay_working_runtime(&native, &warm_linked.replay)
                .is_err()
        );
        let run = process::Command::new(cwd.join("build/input")).output()?;
        assert!(run.status.success());
        assert_eq!(run.stdout, b"43\n");
        Ok(())
    }

    fn incremental_fixture_plan(
        fixture: &CompilerPlanFixture,
        cwd: &Path,
        compiler: &Path,
        args: &[OsString],
        environment: &[(OsString, OsString)],
        source: &str,
        split_link: bool,
    ) -> Result<(CompilerPlan, Option<NativeLink>)> {
        std::fs::write(cwd.join("input.rs"), source)?;
        let hashed = hash_test_invocation(
            &fixture.rt,
            &fixture.creator,
            compiler,
            cwd,
            args,
            environment,
            &fixture.config,
        )?;
        plan_fixture_compilation(hashed, cwd, &fixture.config, split_link, &fixture.digests)
    }

    fn verify_rust_compiler_plan(
        fixture: &CompilerPlanFixture,
        rustc: &Path,
        split_link: bool,
    ) -> Result<()> {
        verify_compilation(
            fixture,
            rustc,
            &[
                "--crate-name",
                "input",
                "--crate-type",
                if split_link { "bin" } else { "rlib" },
                "--edition=2024",
                "--extern",
                "fixture_dep=deps/libfixture_dep.rmeta",
                "--extern",
                "fixture_dep=deps/libfixture_dep.rlib",
                "-Ldependency=deps",
                "--emit=link,dep-info",
                "--out-dir",
                "build",
                "-Cextra-filename=-stage",
                "input.rs",
            ],
            "input.rs",
            if split_link {
                "fn main() { println!(\"{}\", fixture_dep::value()); }\n"
            } else {
                "pub fn square(x: i32) -> i32 { x*x + fixture_dep::value() }\n"
            },
            split_link,
            |cwd| prepare_rust_metadata_fixture(rustc, cwd),
        )
    }

    fn prepare_rust_metadata_fixture(rustc: &Path, cwd: &Path) -> Result<()> {
        std::fs::create_dir(cwd.join("deps"))?;
        std::fs::write(cwd.join("fixture_dep.rs"), b"pub fn value() -> i32 { 49 }")?;
        // Compiler oracle constructs the dependency of the actual managed fixture.
        let output = process::Command::new(rustc)
            .current_dir(cwd)
            .args([
                "--crate-name",
                "fixture_dep",
                "--crate-type=rlib",
                "--edition=2024",
                "--emit=metadata,link",
                "-Zembed-metadata=no",
                "--out-dir",
                "deps",
                "fixture_dep.rs",
            ])
            .output()?;
        ensure!(
            output.status.success(),
            "metadata fixture: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    fn verify_rust_compiler_plan_static_archive(
        fixture: &CompilerPlanFixture,
        rustc: &Path,
    ) -> Result<()> {
        verify_compilation(
            fixture,
            rustc,
            &[
                "--crate-name",
                "input",
                "--crate-type",
                "staticlib",
                "--emit=link,dep-info",
                "--out-dir",
                "build",
                "-Cextra-filename=-stage",
                "-Lnative=first",
                "-Lnative=second",
                "-l",
                "static=fixture",
                "input.rs",
            ],
            "input.rs",
            "extern \"C\" { fn fixture() -> i32; } pub fn value() -> i32 { unsafe { fixture() } }\n",
            true,
            |_| Ok(()),
        )
    }
}
