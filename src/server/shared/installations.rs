//! Administrator-provisioned CAS installations. A root descriptor identifies
//! a live mounted generation; neither an installation path nor a catalog
//! attestation grants access to the generation's content.
use crate::build_runtime::{
    BlobRef, InstallationMount, ReferenceBlobProvider, RetainedTreeMetadata, TreeEntry, TreeId,
    TreeManifest, TreePath,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::Path,
    sync::Arc,
};

#[cfg(feature = "dist-server")]
mod images;
mod layout;
mod libraries;
mod rust_identity;
pub use rust_identity::RustIdentity;
#[cfg(feature = "dist-server")]
pub(in crate::server) mod rust;
pub use layout::PreparedEnvironment;
use libraries::Groups;
pub use libraries::LibraryGroup;

pub(super) type Generation = (u64, u64);

pub(super) fn identity(file: &File) -> Result<Generation> {
    let metadata = file.metadata()?;
    ensure!(metadata.is_dir(), "installation root is not a directory");
    Ok((metadata.dev(), metadata.ino()))
}

// The image admission index contains compiler roles and component identities.
// Standalone installations additionally carry their shallow lookup index and
// selectable Rust library groups.
#[derive(Clone, Serialize, Deserialize)]
pub struct Index {
    pub tree: TreeId,
    entries: BTreeMap<TreePath, TreeEntry>,
    linked: BTreeSet<TreePath>,
    pub targets: BTreeSet<String>,
    compilers: BTreeMap<TreePath, IndexedCompiler>,
    pub libraries: BTreeMap<TreePath, LibraryGroup>,
    layout: Option<layout::ImageLayout>,
}

#[derive(Clone, Serialize, Deserialize)]
struct IndexedCompiler {
    driver: crate::build_runtime::CompilerDriver,
    executable: BlobRef,
    semantic: crate::build_runtime::ContentId,
    rust: Option<RustIdentity>,
}

fn regular_file(tree: &TreeManifest, path: &[u8]) -> Result<Option<BlobRef>> {
    use crate::build_runtime::runtime_receipt::{
        ObservedPath,
        namespace::{ManifestNamespace, ManifestObject, NamespaceLookup},
    };
    let namespace = ManifestNamespace::new(tree, BTreeMap::new())?;
    Ok(
        match namespace.resolve(&ObservedPath::new(path.to_vec())?, true)? {
            NamespaceLookup::Present {
                object: ManifestObject::Entry(TreeEntry::File { blob, .. }),
                ..
            } => Some(*blob),
            _ => None,
        },
    )
}

fn within_levels(path: &[u8], levels: usize) -> bool {
    path.split(|&byte| byte == b'/').nth(levels).is_none()
}

fn shallow(path: &[u8]) -> bool {
    within_levels(path, 3)
}

impl Index {
    #[cfg(any(feature = "dist-server", test))]
    fn new(
        id: TreeId,
        tree: &TreeManifest,
        targets: BTreeSet<String>,
        compilers: BTreeMap<TreePath, crate::build_runtime::CompilerDriver>,
        libraries: BTreeMap<TreePath, LibraryGroup>,
        layout: Option<layout::ImageLayout>,
        compiler_identities: &BTreeMap<TreePath, crate::build_runtime::ContentId>,
    ) -> Result<Self> {
        let compilers = compilers
            .into_iter()
            .map(|(path, driver)| {
                let executable = regular_file(tree, &[b"/", path.as_bytes()].concat())?
                    .context("declared compiler missing from installation")?;
                let rust = if let crate::build_runtime::CompilerDriver::Rust { verbose_version } =
                    &driver
                {
                    let host = verbose_version
                        .lines()
                        .find_map(|line| line.strip_prefix("host: "))
                        .context("Rust descriptor missing host triple")?;
                    Some(rust_identity::rust_identity(tree, &path, host, &targets)?)
                } else {
                    None
                };
                let semantic = rust
                    .as_ref()
                    .map(|rust| rust.compiler)
                    .or_else(|| compiler_identities.get(&path).copied())
                    .unwrap_or(crate::build_runtime::ContentId(id.0));
                Ok((
                    path,
                    IndexedCompiler {
                        driver,
                        executable,
                        semantic,
                        rust,
                    },
                ))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            tree: id,
            entries: if layout.is_some() {
                BTreeMap::new()
            } else {
                tree.entries
                    .iter()
                    .filter(|(path, _)| shallow(path.as_bytes()))
                    .map(|(path, entry)| (path.clone(), entry.clone()))
                    .collect()
            },
            linked: tree
                .entries
                .values()
                .filter_map(|entry| match entry {
                    TreeEntry::Hardlink(target) => Some(target.clone()),
                    _ => None,
                })
                .collect(),
            targets,
            compilers,
            libraries,
            layout,
        })
    }

    fn caches_shallow(&self, path: &[u8]) -> bool {
        self.layout.is_none() && shallow(path)
    }
}

type Entries = BTreeMap<TreePath, TreeEntry>;
type EntryProvider = Arc<dyn Fn(&[TreePath]) -> Result<Vec<Option<TreeEntry>>> + Send + Sync>;
type SubtreeProvider = Arc<dyn Fn(&TreePath, bool) -> Result<Entries> + Send + Sync>;
pub type LibraryProvider =
    Arc<dyn Fn(&[TreeId]) -> Result<Vec<RetainedTreeMetadata>> + Send + Sync>;

pub struct Proof {
    pub index: Index,
    pub provider: ReferenceBlobProvider,
    pub libraries: LibraryProvider,
    pub(super) entries: EntryProvider,
    pub(super) subtree: SubtreeProvider,
}

// A path is always relative to the admitted generation, never a host
// pathname. Seek over deeper subtrees when only direct children are needed.
fn subtree(entries: &Entries, path: &[u8], direct: bool) -> Entries {
    use std::ops::Bound;
    let mut prefix = path.to_vec();
    if !prefix.is_empty() {
        prefix.push(b'/');
    }
    if !direct {
        return entries
            .range::<[u8], _>((Bound::Included(prefix.as_slice()), Bound::Unbounded))
            .take_while(|(path, _)| path.as_bytes().starts_with(&prefix))
            .map(|(path, entry)| (path.clone(), entry.clone()))
            .collect();
    }
    let mut cursor = prefix.clone();
    let mut result = BTreeMap::new();
    while let Some((key, entry)) = entries
        .range::<[u8], _>((Bound::Included(cursor.as_slice()), Bound::Unbounded))
        .next()
    {
        let Some(name) = key.as_bytes().strip_prefix(prefix.as_slice()) else {
            break;
        };
        if let Some(slash) = name.iter().position(|byte| *byte == b'/') {
            cursor.clear();
            cursor.extend_from_slice(&prefix);
            cursor.extend_from_slice(&name[..slash]);
            cursor.push(b'/' + 1);
        } else {
            result.insert(key.clone(), entry.clone());
            cursor.clear();
            cursor.extend_from_slice(key.as_bytes());
            cursor.push(0);
        }
    }
    result
}

pub(super) struct Mounted {
    source: InstallationSource,
    index: Index,
    encoded: File,
    root: RetainedTreeMetadata,
    root_manifest: std::sync::OnceLock<File>,
    groups: Groups,
    _component_leases: Vec<Arc<crate::build_runtime::TreeLease>>,
}

enum InstallationSource {
    Mount(InstallationMount),
    #[cfg(feature = "dist-server")]
    Rust {
        mount: InstallationMount,
        _directory: rust::MountDirectory,
    },
    #[cfg(feature = "dist-server")]
    Image {
        _root: File,
        lease: crate::build_runtime::TreeLease,
    },
}

impl InstallationSource {
    fn lease(&self) -> &crate::build_runtime::TreeLease {
        match self {
            Self::Mount(mount) => mount.lease(),
            #[cfg(feature = "dist-server")]
            Self::Rust { mount, .. } => mount.lease(),
            #[cfg(feature = "dist-server")]
            Self::Image { lease, .. } => lease,
        }
    }
}

impl Mounted {
    pub(super) const fn encoded(&self) -> &File {
        &self.encoded
    }

    pub(super) fn open(&self, blob: BlobRef) -> Result<(File, crate::build_runtime::BlobEncoding)> {
        ensure!(
            self.root.contains_blob(blob),
            "blob is outside installation generation"
        );
        self.source.lease().open_physical(blob.id)
    }

    fn root_manifest(&self) -> Result<&File> {
        if let Some(file) = self.root_manifest.get() {
            return Ok(file);
        }
        let file = super::probe_artifact::encode(&self.root)?;
        Ok(self.root_manifest.get_or_init(|| file))
    }

    pub(super) fn library_files(&self, trees: &[TreeId]) -> Result<Vec<&File>> {
        trees
            .iter()
            .map(|id| {
                if *id == self.index.tree {
                    self.root_manifest()
                } else {
                    Ok(&self.groups.get(id)?.encoded)
                }
            })
            .collect()
    }

    pub(super) fn entries(&self, paths: &[TreePath]) -> Vec<Option<TreeEntry>> {
        let entries = &self.source.lease().manifest().entries;
        paths
            .iter()
            .map(|path| entries.get(path).cloned())
            .collect()
    }

    pub(super) fn subtree(&self, root: &TreePath, direct: bool) -> Entries {
        subtree(
            &self.source.lease().manifest().entries,
            root.as_bytes(),
            direct,
        )
    }

    fn proof(self: &Arc<Self>) -> Proof {
        let mount = Arc::clone(self);
        let libraries = Arc::clone(self);
        let entries = Arc::clone(self);
        let subtrees = Arc::clone(self);
        Proof {
            index: self.index.clone(),
            entries: Arc::new(move |paths| Ok(entries.entries(paths))),
            subtree: Arc::new(move |root, direct| Ok(subtrees.subtree(root, direct))),
            libraries: Arc::new(move |trees| {
                trees
                    .iter()
                    .map(|id| {
                        if *id == libraries.index.tree {
                            Ok(libraries.root.clone())
                        } else {
                            Ok(libraries.groups.get(id)?.manifest.clone())
                        }
                    })
                    .collect()
            }),
            provider: ReferenceBlobProvider::new(move |blob| {
                let (file, encoding) = mount.open(blob)?;
                Ok(if encoding == crate::build_runtime::BlobEncoding::Raw {
                    crate::build_runtime::OpenedBlob::File(file)
                } else {
                    crate::build_runtime::OpenedBlob::Reader(Box::new(
                        crate::build_runtime::BlobReader::open(file, encoding)?,
                    ))
                })
            }),
        }
    }
}

#[derive(Default)]
pub struct Installations {
    fixed: BTreeMap<Generation, Arc<Mounted>>,
    #[cfg(feature = "dist-server")]
    images: images::Images,
    #[cfg(feature = "dist-server")]
    pub(in crate::server) rust: rust::RustInstallations,
}

impl Installations {
    #[cfg(feature = "dist-server")]
    pub(super) fn load(
        store: &crate::build_runtime::NativeStore,
        mounts: &[crate::config::InstallationMountConfig],
    ) -> Result<Self> {
        use crate::build_runtime::{TreeEntry, TreeMetadata};
        let mut generations = BTreeMap::new();
        for config in mounts {
            ensure!(
                config.root.is_absolute() && config.root.canonicalize()? == config.root,
                "installation root must be canonical and absolute"
            );
            for ancestor in config.root.ancestors() {
                let metadata = fs::metadata(ancestor)?;
                ensure!(
                    metadata.is_dir() && super::root_owned(&metadata),
                    "untrusted installation mountpoint ancestor: {}",
                    ancestor.display()
                );
            }
            let (_, file) = super::digests::open_trusted_catalog(&config.recipe)?;
            let recipe = crate::build_runtime::InstallationRecipe::read(file)?;
            let lease = store
                .publish_installation(&recipe)
                .context("installation component trees must be resident in the local CAS")?;
            let tree = lease.manifest();
            // The configured mount is explicitly public. Its blob broker
            // must not bypass private permissions on any component entry.
            ensure!(
                tree.root == TreeMetadata::COMPILER_DIRECTORY
                    && tree.entries.values().all(|entry| match entry {
                        TreeEntry::Directory(metadata) =>
                            *metadata == TreeMetadata::COMPILER_DIRECTORY,
                        TreeEntry::File { metadata, .. } =>
                            *metadata == TreeMetadata::compiler_file(metadata.mode),
                        _ => true,
                    }),
                "installation recipe has non-public or non-normalized metadata"
            );
            let targets = recipe
                .components
                .keys()
                .filter_map(|name| name.strip_prefix("rust-std-").map(str::to_owned))
                .collect();
            let mount = InstallationMount::new(lease, &config.root, true)?;
            Self::insert(&mut generations, mount, targets, recipe.compilers)?;
        }
        Ok(Self {
            fixed: generations,
            ..Self::default()
        })
    }

    #[cfg(any(feature = "dist-server", test))]
    fn insert(
        generations: &mut BTreeMap<Generation, Arc<Mounted>>,
        mount: InstallationMount,
        targets: BTreeSet<String>,
        compilers: BTreeMap<TreePath, crate::build_runtime::CompilerDriver>,
    ) -> Result<()> {
        let generation = identity(mount.root())?;
        let mounted = Self::describe(
            InstallationSource::Mount(mount),
            targets,
            compilers,
            None,
            &BTreeMap::new(),
        )?;
        ensure!(
            generations.insert(generation, mounted).is_none(),
            "duplicate installation generation"
        );
        Ok(())
    }

    #[cfg(any(feature = "dist-server", test))]
    fn describe(
        source: InstallationSource,
        targets: BTreeSet<String>,
        compilers: crate::build_runtime::CompilerDescriptors,
        image_store: Option<&crate::build_runtime::NativeStore>,
        compiler_identities: &BTreeMap<TreePath, crate::build_runtime::ContentId>,
    ) -> Result<Arc<Mounted>> {
        let tree = source.lease().manifest();
        let mut groups = if image_store.is_some() {
            Groups::default()
        } else {
            Groups::new(tree)?
        };
        let mut component_leases = Vec::new();
        let layout = image_store
            .map(|store| -> Result<_> {
                let layout = layout::ImageLayout::publish(tree, &mut groups)?;
                component_leases = layout.retain(store, &groups)?;
                Ok(layout)
            })
            .transpose()?;
        let index = Index::new(
            source.lease().id(),
            tree,
            targets,
            compilers,
            std::mem::take(&mut groups.selections),
            layout,
            compiler_identities,
        )?;
        let encoded = super::probe_artifact::encode(&index)?;
        let root = RetainedTreeMetadata::from_lease(source.lease());
        Ok(Arc::new(Mounted {
            source,
            index,
            encoded,
            root,
            root_manifest: std::sync::OnceLock::new(),
            groups,
            _component_leases: component_leases,
        }))
    }

    #[cfg(test)]
    pub(crate) fn fixture(mount: InstallationMount, targets: BTreeSet<String>) -> Result<Self> {
        Self::fixture_with_compilers(mount, targets, BTreeMap::new())
    }

    #[cfg(test)]
    pub(crate) fn fixture_with_compilers(
        mount: InstallationMount,
        targets: BTreeSet<String>,
        compilers: crate::build_runtime::CompilerDescriptors,
    ) -> Result<Self> {
        let mut generations = BTreeMap::new();
        Self::insert(&mut generations, mount, targets, compilers)?;
        Ok(Self {
            fixed: generations,
            ..Self::default()
        })
    }

    pub(super) fn get(&self, generation: Generation) -> Result<Option<Arc<Mounted>>> {
        if let Some(mounted) = self.fixed.get(&generation) {
            return Ok(Some(Arc::clone(mounted)));
        }
        #[cfg(feature = "dist-server")]
        {
            if let Some(mounted) = self.rust.get(generation)? {
                return Ok(Some(mounted));
            }
            self.images.get(generation)
        }
        #[cfg(not(feature = "dist-server"))]
        Ok(None)
    }

    /// Public planner connections may prove a live managed Rust lease only;
    /// they cannot admit a caller-provided image or a static installation.
    pub(super) fn planner_rust(&self, generation: Generation) -> Result<Option<Arc<Mounted>>> {
        #[cfg(feature = "dist-server")]
        {
            self.rust.get(generation)
        }
        #[cfg(not(feature = "dist-server"))]
        {
            let _ = generation;
            Ok(None)
        }
    }

    pub(super) fn admit(
        &self,
        root: &File,
        store: Option<&crate::build_runtime::NativeStore>,
    ) -> Result<Option<Arc<Mounted>>> {
        let generation = identity(root)?;
        if let Some(mounted) = self.get(generation)? {
            return Ok(Some(mounted));
        }
        #[cfg(feature = "dist-server")]
        if let Some(store) = store {
            return self.images.admit(root, generation, store);
        }
        let _ = store;
        Ok(None)
    }

    pub(super) fn local(
        &self,
        root: &File,
        store: Option<&crate::build_runtime::NativeStore>,
    ) -> Result<Option<Proof>> {
        Ok(self.admit(root, store)?.as_ref().map(Mounted::proof))
    }
}

/// A full root bind mount is fine, but a submount changes the installation
/// namespace even when the underlying root descriptor still matches.
pub fn unobscured(root: &Path) -> Result<bool> {
    let mounts = fs::read("/proc/self/mountinfo")?;
    for line in mounts
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let path = line
            .split(|byte| *byte == b' ')
            .nth(4)
            .context("invalid mountinfo")?;
        let path = crate::build_runtime::mountinfo_path(path)?;
        if path != root && path.starts_with(root) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The release's compiler role and exact executable selected by the caller.
pub struct ManagedCompiler {
    pub executable: std::path::PathBuf,
    pub root: std::path::PathBuf,
    pub driver: crate::build_runtime::CompilerDriver,
    pub digest: crate::build_runtime::ContentId,
    pub(crate) rust: Option<RustIdentity>,
}

/// Select the descriptor by the actual immutable mount and invoked path.
pub fn compiler_descriptor(
    executable: &Path,
    mut admit: impl FnMut(&File) -> Result<Option<Proof>>,
) -> Result<Option<ManagedCompiler>> {
    use std::os::unix::ffi::OsStrExt;
    let parent = executable.parent().context("compiler path has no parent")?;
    // The usual system binary and ordinary Rustup directory are not
    // managed mounts. Avoid canonicalization and broker calls in that case.
    if rustix::fs::statfs(parent)?.f_type != libc::FUSE_SUPER_MAGIC {
        return Ok(None);
    }
    let parent = parent.canonicalize()?;
    let invoked = parent.join(
        executable
            .file_name()
            .context("compiler path has no filename")?,
    );
    let physical = invoked.canonicalize()?;
    for root in parent.ancestors() {
        let file = File::open(root)?;
        if rustix::fs::fstatfs(&file)?.f_type != libc::FUSE_SUPER_MAGIC {
            break;
        }
        let Some(proof) = admit(&file)? else {
            continue;
        };
        let verified = VerifiedRoot::new(root.to_owned(), file, proof)?;
        let relative = invoked.strip_prefix(root)?;
        let key = TreePath::new(relative.as_os_str().as_bytes().to_vec())?;
        let compiler = verified
            .proof
            .index
            .compilers
            .get(&key)
            .context("compiler is not declared by its managed installation")?;
        let physical = physical
            .strip_prefix(root)
            .context("compiler escapes managed installation")?;
        let entry = verified
            .entry(physical.as_os_str().as_bytes())?
            .context("managed compiler executable missing")?;
        let entry = match entry {
            TreeEntry::Hardlink(target) => verified
                .entry(target.as_bytes())?
                .context("managed compiler hardlink target missing")?,
            entry => entry,
        };
        let TreeEntry::File { blob, metadata } = entry else {
            anyhow::bail!("managed compiler must resolve to a regular executable");
        };
        ensure!(
            metadata.mode & 0o100 != 0,
            "managed compiler is not executable"
        );
        return Ok(Some(ManagedCompiler {
            executable: invoked,
            root: root.to_owned(),
            driver: compiler.driver.clone(),
            digest: blob.id,
            rust: compiler.rust.clone(),
        }));
    }
    Ok(None)
}

/// The runtime launcher exposes the selected immutable build base here.
/// Its contents and logical paths are the same as the caller runtime image.
pub const ENVIRONMENT_ROOT: &str = "/run/sccache-environment";

/// A complete immutable build environment, not a mutable compiler inventory.
pub struct ManagedEnvironment {
    proof: Proof,
    layout: std::sync::OnceLock<Arc<PreparedEnvironment>>,
    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    static_profiles: std::sync::Mutex<
        BTreeMap<
            crate::build_runtime::ContentId,
            Option<Arc<compiler_probe_parser::admission::BoundProfile>>,
        >,
    >,
}

impl ManagedEnvironment {
    pub fn select(
        root: &Path,
        admit: impl FnOnce(&File) -> Result<Option<Proof>>,
    ) -> Result<Option<Self>> {
        let descriptor = match File::open(root) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let proof = admit(&descriptor)?.context("selected build environment is not admitted")?;
        Ok(Some(Self {
            proof,
            layout: std::sync::OnceLock::new(),
            #[cfg(all(
                feature = "dist-client",
                target_os = "linux",
                target_env = "gnu",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            static_profiles: std::sync::Mutex::new(BTreeMap::new()),
        }))
    }

    pub const fn id(&self) -> TreeId {
        self.proof.index.tree
    }

    /// All consumers share one decoded component index per executor.
    /// Whole-tree metadata is needed only for a nonpartitioned installation.
    pub fn layout(&self) -> Result<Arc<PreparedEnvironment>> {
        if let Some(layout) = self.layout.get() {
            return Ok(Arc::clone(layout));
        }
        let layout = match &self.proof.index.layout {
            Some(layout) => layout.prepare(&self.proof)?,
            None => PreparedEnvironment::whole(prepare_generation(&self.proof)?),
        };
        Ok(Arc::clone(self.layout.get_or_init(|| Arc::new(layout))))
    }

    #[cfg(all(
        feature = "dist-client",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn static_probe_profile(
        &self,
        driver: crate::build_runtime::ContentId,
    ) -> Result<Option<Arc<compiler_probe_parser::admission::BoundProfile>>> {
        let mut profiles = self
            .static_profiles
            .lock()
            .map_err(|_| anyhow::anyhow!("static probe profile lock poisoned"))?;
        if let Some(profile) = profiles.get(&driver) {
            return Ok(profile.clone());
        }
        let path = std::path::PathBuf::from(format!(
            "/usr/share/sccache/probe-profiles/{}.json",
            driver.to_hex()
        ));
        let profile = if let Some(blob) = self.file(&path)? {
            if blob.size > 32 * 1024 * 1024 {
                None
            } else {
                let bytes = sccache_bounded_io::read(self.proof.provider.open(blob)?, blob.size)?;
                if bytes.len() as u64 == blob.size {
                    compiler_probe_parser::admission::BoundProfile::decode(
                        &bytes,
                        blob.id.0,
                        driver.0,
                        self.id().0,
                    )
                    .ok()
                    .map(Arc::new)
                } else {
                    None
                }
            }
        } else {
            None
        };
        profiles.insert(driver, profile.clone());
        drop(profiles);
        Ok(profile)
    }

    /// Compiler grammar is indexed at installation time. The fast query
    /// path need not construct the full tree just to recognize a driver.
    pub(crate) fn driver(
        &self,
        executable: &Path,
    ) -> Option<&crate::build_runtime::CompilerDriver> {
        let relative = executable.strip_prefix("/").ok()?;
        self.proof
            .index
            .compilers
            .get(relative.as_os_str().as_encoded_bytes())
            .map(|compiler| &compiler.driver)
    }

    /// Content identity of the provisioned implementation selected by this
    /// driver role. Unlike the execution image, it excludes other packages.
    pub(crate) fn compiler_identity(
        &self,
        executable: &Path,
    ) -> Option<crate::build_runtime::ContentId> {
        let relative = executable.strip_prefix("/").ok()?;
        self.proof
            .index
            .compilers
            .get(relative.as_os_str().as_encoded_bytes())
            .map(|compiler| compiler.semantic)
    }

    /// The invocation name, not the symlink's target basename, selects
    /// compiler grammar (gcc/g++, clang/clang++, etc.).
    pub fn compiler(&self, executable: &Path) -> Result<Option<ManagedCompiler>> {
        use std::os::unix::ffi::OsStrExt;
        let Ok(relative) = executable.strip_prefix("/") else {
            return Ok(None);
        };
        let key = relative.as_os_str().as_bytes();
        let Some(compiler) = self.proof.index.compilers.get(key) else {
            return Ok(None);
        };
        let root = executable
            .parent()
            .and_then(Path::parent)
            .context("compiler has no installation directory")?
            .to_owned();
        Ok(Some(ManagedCompiler {
            executable: executable.to_owned(),
            root,
            driver: compiler.driver.clone(),
            digest: compiler.executable.id,
            rust: compiler.rust.clone(),
        }))
    }

    /// Resolve regular files using the immutable namespace, including its
    /// symlink/hardlink topology. No installed file is opened or hashed.
    pub fn file(&self, path: &Path) -> Result<Option<BlobRef>> {
        if !path.is_absolute() {
            return Ok(None);
        }
        self.layout()?.file(path)
    }
}

fn prepare_generation(proof: &Proof) -> Result<crate::build_runtime::PreparedTree> {
    let id = proof.index.tree;
    let mut manifests = (proof.libraries)(&[id])?;
    ensure!(manifests.len() == 1, "invalid installation tree response");
    let manifest = manifests.pop().context("missing installation manifest")?;
    let tree = manifest.prepare(&proof.provider);
    ensure!(tree.id() == id, "installation tree identity mismatch");
    Ok(tree)
}

/// Executor-local admission. This is a live root, not an assertion about
/// arbitrary paths with the same spelling. Ordinary files outside it still
/// follow normal toolchain discovery and capture.
pub struct VerifiedRoot {
    root: std::path::PathBuf,
    descriptor: File,
    pub proof: Proof,
    entries: RefCell<BTreeMap<TreePath, Option<TreeEntry>>>,
}

impl VerifiedRoot {
    pub(crate) fn new(root: std::path::PathBuf, descriptor: File, proof: Proof) -> Result<Self> {
        let result = Self {
            root,
            descriptor,
            proof,
            entries: RefCell::default(),
        };
        result.validate()?;
        Ok(result)
    }

    /// Reuse the already admitted immutable installation for a declared query.
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn prepare_tree(&self) -> Result<crate::build_runtime::PreparedTree> {
        prepare_generation(&self.proof)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.root
    }

    pub(crate) fn validate(&self) -> Result<()> {
        let current = File::open(&self.root)?;
        ensure!(
            identity(&current)? == identity(&self.descriptor)? && unobscured(&self.root)?,
            "immutable installation namespace changed during preparation"
        );
        Ok(())
    }

    pub(crate) fn entry(&self, path: &[u8]) -> Result<Option<TreeEntry>> {
        if self.proof.index.caches_shallow(path) {
            return Ok(self.proof.index.entries.get(path).cloned());
        }
        if let Some(entry) = self.entries.borrow().get(path) {
            return Ok(entry.clone());
        }
        let path = TreePath::new(path.to_vec())?;
        self.fetch_entries(std::slice::from_ref(&path))?;
        Ok(self.entries.borrow().get(&path).cloned().flatten())
    }

    fn fetch_entries(&self, paths: &[TreePath]) -> Result<()> {
        for batch in paths.chunks(crate::build_runtime::MAX_DESCRIPTOR_BATCH) {
            let entries = (self.proof.entries)(batch)?;
            ensure!(
                entries.len() == batch.len(),
                "installation entry count mismatch"
            );
            self.entries
                .borrow_mut()
                .extend(batch.iter().cloned().zip(entries));
        }
        Ok(())
    }

    /// The runtime resolver determines its complete physical file list
    /// first. Batch any deeper metadata lookups, without opening descriptors
    /// for the individual installed files.
    pub(crate) fn prefetch<'a>(&self, paths: impl Iterator<Item = &'a Path>) -> Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let cached = self.entries.borrow();
        let paths = paths
            .filter_map(|path| path.strip_prefix(&self.root).ok())
            .map(|path| path.as_os_str().as_bytes())
            .filter(|path| !self.proof.index.caches_shallow(path) && !cached.contains_key(*path))
            .map(|path| TreePath::new(path.to_vec()))
            .collect::<Result<BTreeSet<_>>>()?;
        drop(cached);
        self.fetch_entries(&paths.into_iter().collect::<Vec<_>>())
    }

    pub(crate) fn children(&self, path: &[u8]) -> Result<Entries> {
        if self.proof.index.layout.is_none() && within_levels(path, 2) {
            return Ok(subtree(&self.proof.index.entries, path, true));
        }
        self.fetch_subtree(path, true)
    }

    pub(crate) fn descendants(&self, path: &[u8]) -> Result<Entries> {
        self.fetch_subtree(path, false)
    }

    fn fetch_subtree(&self, path: &[u8], direct: bool) -> Result<Entries> {
        let entries = (self.proof.subtree)(&TreePath::new(path.to_vec())?, direct)?;
        self.entries.borrow_mut().extend(
            entries
                .iter()
                .filter(|(path, _)| !self.proof.index.caches_shallow(path.as_bytes()))
                .map(|(path, entry)| (path.clone(), Some(entry.clone()))),
        );
        Ok(entries)
    }

    /// The caller passes a physically resolved path. The manifest supplies
    /// ordinary file bytes directly; only actual hardlink classes need inode
    /// metadata to compose with separately discovered runtime files.
    pub(crate) fn add_reference(
        &self,
        source: &Path,
        mapping: &mut crate::build_runtime::MappedTree,
        destination: crate::build_runtime::TreePath,
    ) -> Result<bool> {
        use crate::build_runtime::{FileVersion, TreeEntry, TreeMetadata};
        use std::os::unix::ffi::OsStrExt;
        let Ok(relative) = source.strip_prefix(&self.root) else {
            return Ok(false);
        };
        let path = relative.as_os_str().as_bytes();
        let entry = self.entry(path)?.with_context(|| {
            format!(
                "resolved installation file absent from live manifest: {}",
                source.display()
            )
        })?;
        let (entry, linked) = match entry {
            TreeEntry::Hardlink(target) => (
                self.entry(target.as_bytes())?
                    .context("missing installation hardlink")?,
                true,
            ),
            entry => (entry, self.proof.index.linked.contains(path)),
        };
        let TreeEntry::File { blob, metadata } = entry else {
            anyhow::bail!(
                "resolved installation source is not a regular file: {}",
                source.display()
            );
        };
        let version = if linked {
            let stat = fs::metadata(source)?;
            ensure!(
                stat.dev() == self.descriptor.metadata()?.dev() && stat.nlink() > 1,
                "installation hardlink changed"
            );
            Some(FileVersion::from(&stat))
        } else {
            None
        };
        mapping.add_reference_with_version(
            destination,
            blob,
            TreeMetadata::compiler_file(metadata.mode),
            self.proof.provider.clone(),
            version,
        )?;
        Ok(true)
    }
}
