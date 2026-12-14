//! Portable original-package installation metadata.

use crate::{
    BlobRef, PackageIdentity, PackageSource, TreeEntry, TreeId, TreeManifest, TreePath, TreeRecipe,
};
use anyhow::{Context, Result, ensure};

use sccache_binary_codec::encoding;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
};

const MANIFEST_MAGIC: &[u8] = b"sccache-installation-manifest-v3\0";
const RECIPE_MAGIC: &[u8] = b"sccache-installation-recipe-v3\0";
const COMPILER_MAGIC: &[u8] = b"sccache-installation-compilers-v1\0";
pub const COMPILER_METADATA_PATH: &str = ".sccache-compilers";

pub type CompilerDescriptors = BTreeMap<TreePath, CompilerDriver>;

/// Read the installation's compiler role table, independent of host paths.
/// # Errors
/// Invalid or unsupported metadata.
pub fn read_compiler_descriptors(reader: impl Read) -> Result<CompilerDescriptors> {
    read_document(reader, COMPILER_MAGIC)
}

/// Write the role table to a portable immutable installation artifact.
/// # Errors
/// Serialization or I/O failure.
pub fn write_compiler_descriptors(
    writer: impl Write,
    descriptors: &CompilerDescriptors,
) -> Result<()> {
    write_document(writer, COMPILER_MAGIC, descriptors)
}
const MAX_METADATA_BYTES: u64 = 64 * 1024 * 1024;

/// A portable manifest derived from an original verified package. It contains
/// metadata and content identities only; no host-local file versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallationManifest {
    pub source: PackageSource,
    pub package: TreeId,
    pub components: BTreeMap<String, TreeManifest>,
}

pub fn read_document<T: serde::de::DeserializeOwned>(
    mut reader: impl Read,
    magic: &[u8],
) -> Result<T> {
    let mut header = vec![0; magic.len()];
    reader.read_exact(&mut header)?;
    ensure!(header == magic, "unsupported installation metadata format");
    let bytes = sccache_bounded_io::read(reader, MAX_METADATA_BYTES)
        .context("read installation metadata")?;
    Ok(sccache_binary_codec::decode(&bytes, MAX_METADATA_BYTES)?)
}

pub fn write_document<T: Serialize>(
    mut writer: impl Write,
    magic: &[u8],
    document: &T,
) -> Result<()> {
    let encoded = encoding().with_limit(MAX_METADATA_BYTES).encode(document)?;
    ensure!(
        u64::try_from(encoded.len())? <= MAX_METADATA_BYTES,
        "installation metadata exceeds limit"
    );
    writer.write_all(magic)?;
    writer.write_all(&encoded)?;
    Ok(())
}

impl InstallationManifest {
    /// Encode portable package metadata.
    /// # Errors
    /// Returns an error for invalid component manifests or encoding failures.
    pub fn write(&self, writer: impl Write) -> Result<()> {
        self.validate()?;
        write_document(writer, MANIFEST_MAGIC, self)
    }

    /// Decode portable package metadata.
    /// # Errors
    /// Returns an error for invalid data or I/O failure.
    pub fn read(reader: impl Read) -> Result<Self> {
        let manifest: Self = read_document(reader, MANIFEST_MAGIC)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Verify the component metadata and paths.
    /// # Errors
    /// Returns an error for invalid component manifests.
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.components.is_empty(), "empty installation manifest");
        for (name, component) in &self.components {
            ensure!(!name.is_empty(), "empty installation component name");
            component.validate()?;
        }
        Ok(())
    }

    /// The expected regular file contents, including hardlinks.
    /// # Errors
    /// Returns an error for conflicting component files.
    pub fn files(&self) -> Result<BTreeMap<TreePath, BlobRef>> {
        let mut files = BTreeMap::new();
        for component in self.components.values() {
            for (path, entry) in &component.entries {
                let entry = if let TreeEntry::Hardlink(target) = entry {
                    component
                        .entries
                        .get(target)
                        .context("installation hardlink target missing")?
                } else {
                    entry
                };
                if let TreeEntry::File { blob, .. } = entry
                    && let Some(previous) = files.insert(path.clone(), *blob)
                {
                    ensure!(
                        previous == *blob,
                        "conflicting installation component files"
                    );
                }
            }
        }
        Ok(files)
    }
}

/// One installed component selected from a verified archive. The installed
/// name can include its target triple even when the archive's component
/// directory uses an unqualified package name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledComponent {
    pub package: PackageIdentity,
    pub component: String,
}

/// Compiler driver metadata supplied by the release owner. The driver path
/// in the installation recipe selects its invocation grammar; the tree
/// supplies the executable content identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompilerDriver {
    Rust {
        verbose_version: String,
        // Retain the encoded None slot to preserve existing installation tree identities.
        clippy_metadata: Option<String>,
    },
    Gcc {
        version: String,
        cxx: bool,
    },
    Clang {
        version: String,
        cxx: bool,
        apple: bool,
    },
    ClangCl {
        version: String,
        includes_prefix: String,
    },
    Msvc {
        version: String,
        includes_prefix: String,
    },
    Nvcc {
        version: String,
        host: CudaHost,
        host_version: String,
    },
    CudaFrontend {
        version: String,
    },
    CudaOptimizer {
        version: String,
    },
    CudaAssembler {
        version: String,
    },
    Nvhpc {
        version: String,
        cxx: bool,
    },
    Diab {
        version: String,
    },
    TaskingVx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CudaHost {
    Gcc,
    Msvc,
    Nvhpc,
}

/// Portable release selection, independent of the installing host and its
/// inode versions. Each original package appears once and its selected
/// component trees can be composed without reading file bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallationRecipe {
    pub release: String,
    pub packages: BTreeMap<PackageIdentity, InstallationManifest>,
    pub components: BTreeMap<String, InstalledComponent>,
    pub compilers: CompilerDescriptors,
}

#[cfg(all(target_os = "linux", feature = "store"))]
impl crate::NativeStore {
    /// Publish the complete immutable installation generation, including its
    /// compiler roles, as one indexed CAS tree. The component leases retain
    /// the existing bytes while the new root is published.
    ///
    /// # Errors
    /// Missing package content, conflicting installation metadata or CAS
    /// publication failure.
    pub fn publish_installation(
        &self,
        installation: &InstallationRecipe,
    ) -> Result<crate::TreeLease> {
        use crate::{TreeLayer, TreeLayerKind, TreeMetadata};
        let mut recipe = installation.tree_recipe()?;
        let mut metadata = Vec::new();
        write_compiler_descriptors(&mut metadata, &installation.compilers)?;
        let staged = self.stage(metadata.as_slice())?;
        let metadata_tree = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([(
                TreePath::new(COMPILER_METADATA_PATH.as_bytes().to_vec())?,
                TreeEntry::File {
                    blob: staged.reference(),
                    metadata: TreeMetadata::compiler_file(0o644),
                },
            )]),
        };
        let metadata_lease = self.publish_tree_pinned(&metadata_tree, vec![staged])?;
        recipe.layers.push(TreeLayer {
            kind: TreeLayerKind::Immutable,
            tree: metadata_lease.id(),
            source: None,
            destination: None,
        });
        let composed = self.lease_recipe(&recipe)?;
        self.publish_tree_pinned(composed.manifest(), Vec::new())
    }

    /// Project the declared installation payload of an original toolchain
    /// archive without executing installer scripts or reading file contents.
    ///
    /// # Errors
    /// Missing payload, invalid topology or CAS publication failure.
    pub fn publish_toolchain_component(
        &self,
        package: &crate::VerifiedPackage,
        source: Option<&TreePath>,
        excluded: &std::collections::BTreeSet<TreePath>,
    ) -> Result<InstallationManifest> {
        use crate::TreeMetadata;
        let original = package.tree().manifest();
        if let Some(source) = source {
            ensure!(
                matches!(original.entries.get(source), Some(TreeEntry::Directory(_))),
                "toolchain payload root is not a directory"
            );
        }
        let mut selected = BTreeMap::new();
        for path in original.entries.keys() {
            let bytes = path.as_bytes();
            let relative = match source {
                Some(source) => {
                    let Some(relative) = bytes
                        .strip_prefix(source.as_bytes())
                        .and_then(|path| path.strip_prefix(b"/"))
                    else {
                        continue;
                    };
                    relative
                }
                None => bytes,
            };
            let relative = TreePath::new(relative.to_vec())?;
            if excluded.contains(&relative)
                || relative.ancestors().any(|parent| excluded.contains(parent))
            {
                continue;
            }
            selected.insert(path, relative);
        }
        ensure!(
            !selected.is_empty(),
            "toolchain archive has no selected installation payload"
        );
        let mut component = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::new(),
        };
        crate::recipe::project_entries(original, &selected, &mut component)?;
        component.normalize_generated_metadata();
        component.validate()?;
        self.publish_tree(&component, Vec::new())?;
        Ok(InstallationManifest {
            source: package.source(),
            package: package.tree().id(),
            components: BTreeMap::from([("toolchain".to_owned(), component)]),
        })
    }
}

impl InstallationRecipe {
    /// Select only installed components and retain their exact upstream
    /// provenance. Unselected payload in a multi-component archive is not
    /// used for local attestation or tree assembly.
    /// # Errors
    /// Returns an error for missing or conflicting package metadata.
    pub fn selected_manifests(&self) -> Result<Vec<InstallationManifest>> {
        ensure!(
            !self.release.is_empty() && !self.components.is_empty(),
            "empty installation recipe"
        );
        let mut selected = BTreeMap::<PackageIdentity, InstallationManifest>::new();
        for (name, component) in &self.components {
            ensure!(!name.is_empty(), "empty installed component name");
            let manifest = self
                .packages
                .get(&component.package)
                .context("installation package missing")?;
            ensure!(
                manifest.source.identity == component.package,
                "installation package identity mismatch"
            );
            let tree = manifest
                .components
                .get(&component.component)
                .context("installation component missing")?;
            let selection =
                selected
                    .entry(component.package)
                    .or_insert_with(|| InstallationManifest {
                        source: manifest.source,
                        package: manifest.package,
                        components: BTreeMap::new(),
                    });
            selection
                .components
                .insert(component.component.clone(), tree.clone());
        }
        ensure!(
            selected.len() == self.packages.len(),
            "unreferenced installation package"
        );
        let manifests = selected.into_values().collect::<Vec<_>>();
        for manifest in &manifests {
            manifest.validate()?;
        }
        Ok(manifests)
    }

    /// Derive the normalized immutable installed tree recipe. Validate
    /// overlapping paths and content now rather than on a remote worker.
    /// # Errors
    /// Returns an error for incomplete or conflicting component trees.
    pub fn tree_recipe(&self) -> Result<TreeRecipe> {
        let manifests = self.selected_manifests()?;
        let mut trees = BTreeMap::new();
        let mut directories = None;
        for tree in manifests
            .iter()
            .flat_map(|manifest| manifest.components.values())
        {
            if let Some(previous) = directories {
                ensure!(
                    previous == tree.root,
                    "inconsistent installation directory normalization"
                );
            } else {
                directories = Some(tree.root);
            }
            let id = tree.id()?;
            if let Some(previous) = trees.insert(id, tree) {
                ensure!(
                    previous == tree,
                    "conflicting identical component identifiers"
                );
            }
        }
        let recipe = TreeRecipe::union(
            directories.context("empty installation tree")?,
            trees.keys().copied(),
        );
        let manifest = recipe.compose(&trees)?;
        ensure!(
            !manifest
                .entries
                .contains_key(COMPILER_METADATA_PATH.as_bytes()),
            "reserved installation compiler metadata path"
        );
        ensure!(
            !self.compilers.is_empty(),
            "installation has no compiler descriptors"
        );
        for (path, driver) in &self.compilers {
            ensure!(
                matches!(manifest.entries.get(path), Some(TreeEntry::File { metadata, .. }) if metadata.mode & 0o100 != 0)
                    || matches!(
                        manifest.entries.get(path),
                        Some(TreeEntry::Symlink { .. } | TreeEntry::Hardlink(_))
                    ),
                "compiler descriptor does not name an executable installation entry"
            );
            if let CompilerDriver::Rust {
                verbose_version, ..
            } = driver
            {
                ensure!(
                    verbose_version.starts_with("rustc ")
                        && verbose_version.lines().any(|line| line
                            .strip_prefix("host: ")
                            .is_some_and(|host| !host.is_empty()))
                        && verbose_version.lines().any(|line| line
                            .strip_prefix("release: ")
                            .is_some_and(|release| !release.is_empty())),
                    "invalid Rust compiler release metadata"
                );
            }
        }
        Ok(recipe)
    }

    /// Encode the portable release selection and its component manifests.
    /// # Errors
    /// Returns an error for invalid recipe metadata or serialization failure.
    pub fn write(&self, writer: impl Write) -> Result<()> {
        self.tree_recipe()?;
        write_document(writer, RECIPE_MAGIC, self)
    }

    /// Decode and validate an installation recipe from a trusted source.
    /// # Errors
    /// Returns an error for malformed, incomplete or conflicting metadata.
    pub fn read(reader: impl Read) -> Result<Self> {
        let recipe: Self = read_document(reader, RECIPE_MAGIC)?;
        recipe.tree_recipe()?;
        Ok(recipe)
    }
}
