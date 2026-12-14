//! On-demand toolchain generations. The shared store is the only byte store;
//! live mounts hold normal tree leases and are reclaimed when no caller uses
//! them. Selection records contain only the generation identity.
use super::{Generation, InstallationSource, Installations, Mounted, identity};
use crate::{
    build_runtime::{InstallationMount, NativeStore, TreeEntry, TreeId, TreeLease},
    dist::native::{NativeCacheClient, map_bounded, result_session::NativeResultSession},
    rust_toolchain::{NATIVE_CLIPPY_COMPONENT, ReleaseRequest, ResolvedRelease},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    fs,
    num::NonZeroUsize,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, SystemTime},
};

const MOUNT_ROOT: &str = "/run/sccache-shared/toolchains";
const ALIAS_FRESHNESS: Duration = Duration::from_secs(3600);

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
struct Selection {
    tree: TreeId,
    checked: SystemTime,
}

#[derive(Default)]
struct State {
    mounts: BTreeMap<TreeId, (Generation, Arc<Mounted>)>,
}

impl State {
    fn prune(&mut self) {
        self.mounts
            .retain(|_, (_, mount)| Arc::strong_count(mount) > 1);
    }
}

#[derive(Default)]
pub(in crate::server) struct RustInstallations {
    state: Arc<Mutex<State>>,
    // Cold acquisition is serialized separately from warm mount lookup.
    provisioning: Mutex<()>,
    companions: BTreeMap<String, crate::dist::native::PackageLocator>,
    companion_catalog: Option<crate::build_runtime::ContentId>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CompanionPackage {
    sha256: String,
    compression: String,
    upstream: String,
    path: String,
}

fn companion_catalog(path: &Path) -> Result<BTreeMap<String, crate::dist::native::PackageLocator>> {
    use crate::{
        build_runtime::{PackageCompression, PackageIdentity},
        dist::native::PackageLocator,
    };
    let (_, file) = super::super::digests::open_trusted_catalog(path)?;
    let document = sccache_bounded_io::read_file(file, 1024 * 1024)?;
    let records: BTreeMap<String, CompanionPackage> =
        toml::from_str(std::str::from_utf8(&document)?)?;
    records
        .into_iter()
        .map(|(rustc, package)| {
            ensure!(
                rustc
                    == PackageIdentity::from_sha256_hex(&rustc, PackageCompression::Xz)?
                        .checksum_hex(),
                "compiler checksum must use canonical lowercase hexadecimal"
            );
            let locator = PackageLocator {
                identity: PackageIdentity::from_sha256_hex(
                    &package.sha256,
                    package.compression.parse()?,
                )?,
                expected_size: None,
                upstream: package.upstream,
                path: package.path,
            };
            locator.validate()?;
            Ok((rustc, locator))
        })
        .collect()
}

pub(super) struct MountDirectory(PathBuf);

impl Drop for MountDirectory {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir(&self.0) {
            log::debug!("remove toolchain mountpoint {}: {error}", self.0.display());
        }
    }
}

pub(in crate::server) struct RustMountLease {
    root: PathBuf,
    mounted: Option<Arc<Mounted>>,
    state: Arc<Mutex<State>>,
}

impl RustMountLease {
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }
}

impl Drop for RustMountLease {
    fn drop(&mut self) {
        // Serialize the last lease release with a subsequent mount at the
        // same content-addressed pathname. Broker proof references may keep
        // the mount alive until their preparation connection closes.
        if let Ok(mut state) = self.state.lock() {
            drop(self.mounted.take());
            state.prune();
        }
    }
}

fn trusted_directory(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        ensure!(
            metadata.is_dir() && super::super::root_owned(&metadata),
            "untrusted Rust installation directory: {}",
            ancestor.display()
        );
    }
    Ok(())
}

fn create_directory(path: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o755).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    trusted_directory(path)
}

fn selection_path(
    store: &NativeStore,
    request: &ReleaseRequest,
    companion_catalog: Option<crate::build_runtime::ContentId>,
) -> Result<PathBuf> {
    let directory = store.root().join("rust-installations");
    fs::create_dir_all(&directory)?;
    let key = sccache_binary_codec::encoding().digest(
        b"rust-installation-selection-v2",
        &(request, companion_catalog),
    )?;
    Ok(directory.join(crate::build_runtime::ContentId(key).to_hex()))
}

fn read_selection(
    path: &Path,
    request: &ReleaseRequest,
    offline: bool,
) -> Result<Option<Selection>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let selection: Selection = sccache_binary_codec::decode(&bytes, 4096)?;
    let fresh = selection
        .checked
        .elapsed()
        .is_ok_and(|age| age < ALIAS_FRESHNESS);
    Ok((offline || request.is_pinned() || fresh).then_some(selection))
}

fn write_selection(path: &Path, tree: TreeId) -> Result<()> {
    use std::io::Write;
    let bytes = sccache_binary_codec::encoding().encode(&Selection {
        tree,
        checked: SystemTime::now(),
    })?;
    sccache_atomic_file::replace(path, sccache_atomic_file::Durability::File, |file| {
        file.write_all(&bytes)?;
        Ok(())
    })
}

impl RustInstallations {
    pub(super) fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let companions = companion_catalog(path)?;
        let companion_catalog = Some(crate::build_runtime::ContentId(
            sccache_binary_codec::encoding().digest(b"native-clippy-catalog-v1", &companions)?,
        ));
        Ok(Self {
            companions,
            companion_catalog,
            ..Self::default()
        })
    }

    fn state(&self) -> Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| anyhow::anyhow!("Rust installation mount index poisoned"))
    }

    pub(super) fn get(&self, generation: Generation) -> Result<Option<Arc<Mounted>>> {
        Ok(self
            .state()?
            .mounts
            .values()
            .find(|(id, _)| *id == generation)
            .map(|(_, mount)| Arc::clone(mount)))
    }

    fn mount(&self, lease: TreeLease, request: &ReleaseRequest) -> Result<RustMountLease> {
        let mut state = self.state()?;
        let tree = lease.id();
        let root = Path::new(MOUNT_ROOT).join(crate::build_runtime::ContentId(tree.0).to_hex());
        if let Some((_, mounted)) = state.mounts.get(&tree) {
            return Ok(RustMountLease {
                root,
                mounted: Some(Arc::clone(mounted)),
                state: Arc::clone(&self.state),
            });
        }
        state.prune();
        create_directory(Path::new(MOUNT_ROOT))?;
        create_directory(&root)?;
        let directory = MountDirectory(root.clone());
        let Some(TreeEntry::File { blob, .. }) = lease
            .manifest()
            .entries
            .get(crate::build_runtime::COMPILER_METADATA_PATH.as_bytes())
        else {
            anyhow::bail!("Rust generation missing compiler metadata");
        };
        let compilers =
            crate::build_runtime::read_compiler_descriptors(lease.open_decoded(blob.id)?)?;
        let targets = request
            .targets
            .iter()
            .cloned()
            .chain(std::iter::once(request.host.clone()))
            .collect();
        let mount = InstallationMount::new(lease, &root, true)?;
        let generation = identity(mount.root())?;
        let mounted = Installations::describe(
            InstallationSource::Rust {
                mount,
                _directory: directory,
            },
            targets,
            compilers,
            None,
        )?;
        state
            .mounts
            .insert(tree, (generation, Arc::clone(&mounted)));
        drop(state);
        Ok(RustMountLease {
            root,
            mounted: Some(mounted),
            state: Arc::clone(&self.state),
        })
    }

    fn cached(
        &self,
        store: &NativeStore,
        record: &Path,
        request: &ReleaseRequest,
        offline: bool,
    ) -> Result<Option<RustMountLease>> {
        let Some(selection) = read_selection(record, request, offline)? else {
            return Ok(None);
        };
        store
            .lookup_tree(selection.tree)?
            .map(|lease| self.mount(lease, request))
            .transpose()
    }

    pub(crate) fn acquire(
        &self,
        store: &NativeStore,
        client: &NativeCacheClient,
        request: &ReleaseRequest,
        offline: bool,
        renewal: Duration,
    ) -> Result<RustMountLease> {
        let manifest_path = request.manifest_path()?;
        let companion_catalog = if request.components.contains(NATIVE_CLIPPY_COMPONENT) {
            Some(
                self.companion_catalog
                    .context("native Clippy requires a configured companion catalog")?,
            )
        } else {
            None
        };
        let record = selection_path(store, request, companion_catalog)?;
        if let Some(lease) = self.cached(store, &record, request, offline)? {
            return Ok(lease);
        }
        let _provisioning = self
            .provisioning
            .lock()
            .map_err(|_| anyhow::anyhow!("Rust provisioning lock poisoned"))?;
        if let Some(lease) = self.cached(store, &record, request, offline)? {
            return Ok(lease);
        }
        // Persist release metadata separately from selected generation IDs so
        // offline builds can reconstruct an evicted tree from retained packages.
        let manifest =
            release_metadata(store, client, &manifest_path, request.is_pinned(), offline)?;
        let jobs = NonZeroUsize::MIN.saturating_add(3);
        let release = request.resolve(&manifest, client, jobs, offline, &self.companions)?;
        let lease = hydrate(store, client, &release, offline, renewal, jobs)?;
        write_selection(&record, lease.id())?;
        self.mount(lease, request)
    }
}

fn release_metadata(
    store: &NativeStore,
    client: &NativeCacheClient,
    path: &str,
    pinned: bool,
    offline: bool,
) -> Result<Vec<u8>> {
    use crate::build_runtime::{ContentId, TreeManifest, TreeMetadata, TreePath};
    let directory = store.root().join("rust-installations").join("manifests");
    fs::create_dir_all(&directory)?;
    let record = directory.join(ContentId::of(path.as_bytes()).to_hex());
    let old = match fs::read(&record) {
        Ok(bytes) => Some(sccache_binary_codec::decode::<Selection>(&bytes, 4096)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    if let Some(old) = old
        && (pinned || offline || old.checked.elapsed().is_ok_and(|age| age < ALIAS_FRESHNESS))
        && let Some(lease) = store.lookup_tree(old.tree)?
    {
        let Some(TreeEntry::File { blob, .. }) =
            lease.manifest().entries.get(b"manifest".as_slice())
        else {
            anyhow::bail!("invalid retained Rust release manifest");
        };
        return Ok(sccache_bounded_io::read(
            lease.open_decoded(blob.id)?,
            64 * 1024 * 1024,
        )?);
    }
    ensure!(!offline, "Rust release manifest not cached for offline use");
    let bytes = client.rust_release_manifest(path)?;
    crate::rust_toolchain::validate_release_manifest(&bytes)?;
    let staged = store.stage(bytes.as_slice())?;
    let manifest = TreeManifest {
        root: TreeMetadata::COMPILER_DIRECTORY,
        entries: BTreeMap::from([(
            TreePath::new(b"manifest".to_vec())?,
            TreeEntry::File {
                blob: staged.reference(),
                metadata: TreeMetadata::compiler_file(0o644),
            },
        )]),
    };
    let lease = store.publish_tree_pinned(&manifest, vec![staged])?;
    write_selection(&record, lease.id())?;
    Ok(bytes)
}

fn hydrate(
    store: &NativeStore,
    client: &NativeCacheClient,
    release: &ResolvedRelease,
    offline: bool,
    renewal: Duration,
    jobs: NonZeroUsize,
) -> Result<TreeLease> {
    let mut group = None;
    let mut leases = Vec::new();
    for package in release.recipe.selected_manifests()? {
        let mut absent = Vec::new();
        for tree in package.components.into_values() {
            if let Some(lease) = store.lookup_tree(tree.id()?)? {
                leases.push(lease);
            } else {
                absent.push(tree);
            }
        }
        if absent.is_empty() {
            continue;
        }
        let mut blobs = BTreeMap::new();
        for tree in &absent {
            for (id, size) in tree.blobs()? {
                ensure!(
                    blobs.insert(id, size).is_none_or(|old| old == size),
                    "inconsistent component blob size"
                );
            }
        }
        let reservation = store.reserve_blobs(&blobs)?;
        let mut staged = BTreeMap::new();
        if !reservation.missing().is_empty() {
            if group.is_none() {
                group = Some(NativeResultSession::open(client.clone(), renewal)?);
            }
            let group = group
                .as_ref()
                .context("missing installation retention group")?;
            let locator = release
                .locators
                .get(&package.source.identity)
                .context("missing installer locator")?;
            group.retain_installation_original(
                locator,
                package.source,
                package.package,
                offline,
            )?;
            let downloaded = crate::http_client::io_runtime()?.block_on(map_bounded(
                reservation.missing().iter().copied(),
                jobs,
                |blob| async move {
                    let content = group.read_async(blob).await?;
                    let store = store.clone();
                    tokio::task::spawn_blocking(move || {
                        Ok((blob.id, store.stage_expected(blob, content)?))
                    })
                    .await?
                },
            ))?;
            staged.extend(downloaded);
        }
        for tree in absent {
            let payload = tree
                .blobs()?
                .keys()
                .filter_map(|id| staged.remove(id))
                .collect();
            leases.push(store.publish_tree_pinned(&tree, payload)?);
        }
        drop(reservation);
    }
    let generation = store.publish_installation(&release.recipe)?;
    drop(leases);
    Ok(generation)
}
