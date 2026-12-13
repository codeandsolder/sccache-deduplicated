//! Administrator-provisioned CAS installations. A root descriptor identifies
//! a live mounted generation; neither an installation path nor a catalog
//! attestation grants access to the generation's content.
use crate::build_runtime::{
    BlobRef, InstallationMount, ReferenceBlobProvider, TreeId, TreeManifest, TreePath,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::Path,
    sync::Arc,
};

mod libraries;
use libraries::Groups;
pub(crate) use libraries::LibraryGroup;

pub(super) type Generation = (u64, u64);

pub(super) fn identity(file: &File) -> Result<Generation> {
    let metadata = file.metadata()?;
    ensure!(metadata.is_dir(), "installation root is not a directory");
    Ok((metadata.dev(), metadata.ino()))
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Manifest {
    pub tree: TreeManifest,
    pub targets: BTreeSet<String>,
    pub libraries: BTreeMap<TreePath, LibraryGroup>,
}

pub(crate) type LibraryProvider = Arc<dyn Fn(&[TreeId]) -> Result<Vec<TreeManifest>> + Send + Sync>;

pub(crate) struct Proof {
    pub manifest: Manifest,
    pub provider: ReferenceBlobProvider,
    pub libraries: LibraryProvider,
}

pub(super) struct Mounted {
    mount: InstallationMount,
    manifest: Manifest,
    encoded: File,
    blobs: BTreeMap<crate::build_runtime::ContentId, u64>,
    groups: Groups,
}

impl Mounted {
    pub(super) fn encoded(&self) -> &File {
        &self.encoded
    }

    pub(super) fn open(&self, blob: BlobRef) -> Result<(File, crate::build_runtime::BlobEncoding)> {
        ensure!(
            self.blobs.get(&blob.id) == Some(&blob.size),
            "blob is outside installation generation"
        );
        self.mount.lease().open_physical(blob.id)
    }

    pub(super) fn library_files(&self, trees: &[TreeId]) -> Result<Vec<&File>> {
        trees
            .iter()
            .map(|id| Ok(&self.groups.get(id)?.encoded))
            .collect()
    }

    fn proof(self: &Arc<Self>) -> Proof {
        let mount = Arc::clone(self);
        let libraries = Arc::clone(self);
        Proof {
            manifest: self.manifest.clone(),
            libraries: Arc::new(move |trees| {
                trees
                    .iter()
                    .map(|id| Ok(libraries.groups.get(id)?.manifest.clone()))
                    .collect()
            }),
            provider: ReferenceBlobProvider::new(move |blob| {
                let (file, encoding) = mount.open(blob)?;
                Ok(Box::new(crate::build_runtime::BlobReader::open(
                    file, encoding,
                )?))
            }),
        }
    }
}

#[derive(Default)]
pub(crate) struct Installations(BTreeMap<Generation, Arc<Mounted>>);

impl Installations {
    #[cfg(feature = "dist-server")]
    pub(super) fn load(
        store: &crate::build_runtime::NativeStore,
        mounts: &[crate::config::InstallationMountConfig],
    ) -> Result<Self> {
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
                .lease_recipe(&recipe.tree_recipe()?)
                .context("installation component trees must be resident in the local CAS")?;
            let tree = lease.manifest().clone();
            // The configured mount is explicitly public. Its blob broker
            // must not bypass private permissions on any component entry.
            use crate::build_runtime::{TreeEntry, TreeMetadata};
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
            Self::insert(&mut generations, mount, targets)?;
        }
        Ok(Self(generations))
    }

    #[cfg(any(feature = "dist-server", test))]
    fn insert(
        generations: &mut BTreeMap<Generation, Arc<Mounted>>,
        mount: InstallationMount,
        targets: BTreeSet<String>,
    ) -> Result<()> {
        let tree = mount.lease().manifest().clone();
        let blobs = tree.blobs()?;
        let mut groups = Groups::new(&tree)?;
        let manifest = Manifest {
            tree,
            targets,
            libraries: std::mem::take(&mut groups.selections),
        };
        let encoded = super::probe_artifact::encode(&manifest)?;
        let generation = identity(mount.root())?;
        ensure!(
            generations
                .insert(
                    generation,
                    Arc::new(Mounted {
                        mount,
                        manifest,
                        encoded,
                        blobs,
                        groups,
                    })
                )
                .is_none(),
            "duplicate installation generation"
        );
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn fixture(mount: InstallationMount, targets: BTreeSet<String>) -> Result<Self> {
        let mut generations = BTreeMap::new();
        Self::insert(&mut generations, mount, targets)?;
        Ok(Self(generations))
    }

    pub(super) fn get(&self, generation: Generation) -> Option<&Arc<Mounted>> {
        self.0.get(&generation)
    }

    pub(super) fn local(&self, root: &File) -> Result<Option<Proof>> {
        Ok(self.get(identity(root)?).map(Mounted::proof))
    }
}

/// A full root bind mount is fine, but a submount changes the installation
/// namespace even when the underlying root descriptor still matches.
pub(crate) fn unobscured(root: &Path) -> Result<bool> {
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

/// Executor-local admission. This is a live root, not an assertion about
/// arbitrary paths with the same spelling. Ordinary files outside it still
/// follow normal toolchain discovery and capture.
pub(crate) struct VerifiedRoot {
    root: std::path::PathBuf,
    descriptor: File,
    pub proof: Proof,
    linked: BTreeSet<crate::build_runtime::TreePath>,
}

impl VerifiedRoot {
    pub(crate) fn new(root: std::path::PathBuf, descriptor: File, proof: Proof) -> Result<Self> {
        use crate::build_runtime::TreeEntry;
        let linked = proof
            .manifest
            .tree
            .entries
            .values()
            .filter_map(|entry| {
                if let TreeEntry::Hardlink(target) = entry {
                    Some(target.clone())
                } else {
                    None
                }
            })
            .collect();
        let result = Self {
            root,
            descriptor,
            proof,
            linked,
        };
        result.validate()?;
        Ok(result)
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
        let entries = &self.proof.manifest.tree.entries;
        let Some((path, entry)) = entries.get_key_value(relative.as_os_str().as_bytes()) else {
            anyhow::bail!(
                "resolved installation file absent from live manifest: {}",
                source.display()
            );
        };
        let (entry, linked) = match entry {
            TreeEntry::Hardlink(target) => (
                entries
                    .get(target)
                    .context("missing installation hardlink")?,
                true,
            ),
            entry => (entry, self.linked.contains(path)),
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
            *blob,
            TreeMetadata::compiler_file(metadata.mode),
            self.proof.provider.clone(),
            version,
        )?;
        Ok(true)
    }
}
