//! Image generation components use the existing independent mount contract.
//! Build the cut once at admission, never by walking an installed filesystem
//! or by recomposing the static environment during each compiler invocation.
use crate::build_runtime::{BuildPath, PreparedTree, TreeEntry, TreeId, TreeLayer, TreePath};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use super::Proof;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct ImageLayout {
    residual: TreeId,
    components: BTreeMap<TreePath, TreeId>,
}

/// Shared immutable image metadata. The residual and independent components
/// are the namespace index as well as the actual action inputs.
pub struct PreparedEnvironment {
    #[cfg(feature = "dist-client")]
    sdk_identities: std::sync::Mutex<BTreeMap<String, crate::build_runtime::ContentId>>,
    residual: PreparedTree,
    components: BTreeMap<TreePath, PreparedTree>,
}

impl ImageLayout {
    #[cfg(any(feature = "dist-server", test))]
    pub(super) fn publish(
        image: &crate::build_runtime::TreeManifest,
        groups: &mut super::libraries::Groups,
    ) -> Result<Self> {
        let partition = crate::build_runtime::TreePartition::new(image, sealed_directory, 128)?;
        Ok(Self {
            residual: groups.insert_tree(partition.residual)?,
            components: partition
                .components
                .into_iter()
                .map(|(path, tree)| Ok((path, groups.insert_tree(tree)?)))
                .collect::<Result<_>>()?,
        })
    }

    /// Publish the component identities in the same CAS that already holds
    /// the complete image. No archive or individual file is transferred.
    /// Keep these indexed roots alive for the lifetime of the generation.
    #[cfg(any(feature = "dist-server", test))]
    pub(super) fn retain(
        &self,
        store: &crate::build_runtime::NativeStore,
        groups: &super::libraries::Groups,
    ) -> Result<Vec<std::sync::Arc<crate::build_runtime::TreeLease>>> {
        std::iter::once(self.residual)
            .chain(self.components.values().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|id| {
                if let Some(lease) = store.lookup_shared_tree(id)? {
                    return Ok(lease);
                }
                let tree = groups.get(&id)?.manifest.manifest();
                let lease = store.publish_tree_pinned(tree, Vec::new())?;
                ensure!(lease.id() == id, "image component identity changed");
                Ok(std::sync::Arc::new(lease))
            })
            .collect()
    }

    pub(super) fn prepare(&self, proof: &Proof) -> Result<PreparedEnvironment> {
        let ids = std::iter::once(self.residual)
            .chain(self.components.values().copied())
            .collect::<Vec<_>>();
        let metadata = (proof.libraries)(&ids)?;
        ensure!(
            metadata.len() == ids.len(),
            "invalid image component response"
        );
        let mut trees = metadata
            .into_iter()
            .zip(&ids)
            .map(|(metadata, &id)| {
                ensure!(metadata.id() == id, "image component identity mismatch");
                Ok(metadata.prepare(&proof.provider))
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter();
        let residual = trees.next().context("missing image residual")?;
        let components = self
            .components
            .keys()
            .cloned()
            .zip(trees)
            .collect::<BTreeMap<_, _>>();
        ensure!(
            components.len() == self.components.len(),
            "missing image components"
        );
        Ok(PreparedEnvironment {
            #[cfg(feature = "dist-client")]
            sdk_identities: std::sync::Mutex::default(),
            residual,
            components,
        })
    }
}

// These are image-owned immutable regions, not launcher-provided site
// wrappers, account files or project bind directories. A parent of a mutable
// region cannot become an independent immutable mount.
#[cfg(any(feature = "dist-server", test))]
fn sealed_directory(path: &TreePath) -> bool {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::Path};
    let path = Path::new(OsStr::from_bytes(path.as_bytes()));
    let local = Path::new("usr/local");
    if path.starts_with(local) || local.starts_with(path) {
        return false;
    }
    ["usr", "bin", "sbin", "lib", "lib64"]
        .iter()
        .any(|root| path.starts_with(root))
}

impl PreparedEnvironment {
    pub(crate) const fn whole(tree: PreparedTree) -> Self {
        Self {
            #[cfg(feature = "dist-client")]
            sdk_identities: std::sync::Mutex::new(BTreeMap::new()),
            residual: tree,
            components: BTreeMap::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn partition_fixture(
        generation: &crate::build_runtime::TreeManifest,
    ) -> Result<Self> {
        let provider = crate::build_runtime::ReferenceBlobProvider::new(|_| {
            anyhow::bail!("component preparation must not open blob data")
        });
        let mut groups = super::libraries::Groups::default();
        let layout = ImageLayout::publish(generation, &mut groups)?;
        let prepare = |id| -> Result<_> { Ok(groups.get(&id)?.manifest.prepare(&provider)) };
        Ok(Self {
            #[cfg(feature = "dist-client")]
            sdk_identities: std::sync::Mutex::default(),
            residual: prepare(layout.residual)?,
            components: layout
                .components
                .into_iter()
                .map(|(path, id)| Ok((path, prepare(id)?)))
                .collect::<Result<_>>()?,
        })
    }

    pub const fn residual(&self) -> &PreparedTree {
        &self.residual
    }

    /// Identify the selected ABI's native library namespace once per
    /// immutable SDK, excluding unrelated image components.
    #[cfg(feature = "dist-client")]
    pub(crate) fn native_sdk_identity(
        &self,
        arch: Option<&str>,
    ) -> Result<crate::build_runtime::ContentId> {
        use crate::build_runtime::ContentId;
        let triple = match arch {
            Some("x86_64") => "x86_64-linux-gnu",
            Some("aarch64") => "aarch64-linux-gnu",
            Some("x86") => "i386-linux-gnu",
            Some(other) => other,
            None => std::env::consts::ARCH,
        };
        let mut identities = self
            .sdk_identities
            .lock()
            .map_err(|_| anyhow::anyhow!("native SDK identity memo poisoned"))?;
        if let Some(identity) = identities.get(triple) {
            return Ok(*identity);
        }
        let roots = [
            format!("usr/lib/{triple}/"),
            format!("lib/{triple}/"),
            "usr/lib/".into(),
            "lib/".into(),
        ];
        let mut libraries = BTreeMap::new();
        let collect = |prefix: &[u8],
                       tree: &PreparedTree,
                       libraries: &mut BTreeMap<Vec<u8>, ContentId>|
         -> Result<()> {
            for (relative, entry) in &tree.manifest().entries {
                let path = if prefix.is_empty() {
                    relative.as_bytes().to_vec()
                } else {
                    [prefix, b"/", relative.as_bytes()].concat()
                };
                if !roots.iter().any(|root| {
                    path.strip_prefix(root.as_bytes()).is_some_and(|name| {
                        !name.contains(&b'/')
                            && (name.ends_with(b".a")
                                || name.ends_with(b".so")
                                || name.ends_with(b".o")
                                || name.windows(4).any(|part| part == b".so."))
                    })
                }) {
                    continue;
                }
                let identity = match entry {
                    TreeEntry::File { blob, .. } => blob.id,
                    TreeEntry::Symlink { target, .. } => ContentId::of(target),
                    TreeEntry::Hardlink(target) => {
                        let Some(TreeEntry::File { blob, .. }) =
                            tree.manifest().entries.get(target)
                        else {
                            continue;
                        };
                        blob.id
                    }
                    TreeEntry::Directory(_) => continue,
                };
                libraries.insert(path, identity);
            }
            Ok(())
        };
        collect(b"", &self.residual, &mut libraries)?;
        for (prefix, tree) in &self.components {
            collect(prefix.as_bytes(), tree, &mut libraries)?;
        }
        let identity = ContentId(
            sccache_binary_codec::encoding()
                .digest(b"managed-native-abi-sdk-v1", &(triple, libraries))?,
        );
        identities.insert(triple.to_owned(), identity);
        drop(identities);
        Ok(identity)
    }

    fn location<'a, 'p>(
        &'a self,
        path: &'p [u8],
    ) -> (&'a crate::build_runtime::TreeManifest, &'p [u8]) {
        for (index, _) in path
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, byte)| **byte == b'/')
        {
            let prefix = &path[..index];
            if let Some(component) = self.components.get(prefix) {
                return (component.manifest(), &path[index + 1..]);
            }
        }
        (self.residual.manifest(), path)
    }

    /// Access original names without materializing a flattened image.
    pub fn entry(&self, path: &[u8]) -> Option<&TreeEntry> {
        let (tree, relative) = self.location(path);
        tree.entries.get(relative)
    }

    /// Resolve literal symlinks across the complete image without assembling
    /// or validating another manifest. Hardlinks remain component-local.
    pub fn file(&self, path: &std::path::Path) -> Result<Option<crate::build_runtime::BlobRef>> {
        Ok(self.file_location(path)?.map(|(_, blob)| blob))
    }

    /// The resolved coordinate matters when an action relocates a subtree.
    /// Both the original spelling and the target must remain in the image.
    pub(crate) fn file_location(
        &self,
        path: &std::path::Path,
    ) -> Result<Option<(BuildPath, crate::build_runtime::BlobRef)>> {
        use crate::build_runtime::runtime_receipt::{
            ObservedPath,
            namespace::{ManifestObject, NamespaceLookup, ResolutionPolicy, resolve_path},
        };
        use std::os::unix::ffi::OsStrExt;
        if !path.is_absolute() {
            return Ok(None);
        }
        let resolved = resolve_path(
            &ObservedPath::new(path.as_os_str().as_bytes().to_vec())?,
            ResolutionPolicy::ordinary(true),
            |path| {
                let relative = &path.as_bytes()[1..];
                if relative.is_empty() {
                    return Ok(Some(ManifestObject::Directory(
                        self.residual.manifest().root,
                    )));
                }
                let (tree, relative) = self.location(relative);
                let Some(entry) = tree.entries.get(relative) else {
                    return Ok(None);
                };
                let entry = if let TreeEntry::Hardlink(target) = entry {
                    tree.entries
                        .get(target)
                        .context("missing image hardlink target")?
                } else {
                    entry
                };
                Ok(Some(ManifestObject::Entry(entry)))
            },
        )?;
        Ok(match resolved {
            NamespaceLookup::Present {
                path,
                object: ManifestObject::Entry(TreeEntry::File { blob, .. }),
            } => Some((path, *blob)),
            _ => None,
        })
    }

    /// Mount independent components directly; compose only components
    /// intersecting actual dynamic inputs or private output/scratch coordinates.
    pub fn apply(
        &self,
        inputs: &mut Vec<PreparedTree>,
        private: &BTreeSet<BuildPath>,
    ) -> Result<(Vec<TreeLayer>, BTreeMap<BuildPath, TreeId>)> {
        if !inputs.iter().any(|tree| tree.id() == self.residual.id()) {
            inputs.push(self.residual.clone());
        }
        let root_inputs = inputs.len();
        let mut layers = inputs
            .iter()
            .map(|tree| TreeLayer {
                tree: tree.id(),

                source: None,
                destination: None,
            })
            .collect::<Vec<_>>();
        let mut mounts = BTreeMap::new();
        for (path, component) in &self.components {
            let absolute = BuildPath::new([b"/", path.as_bytes()].concat())?;
            let overlaps = private.iter().any(|other| {
                other.within(absolute.as_bytes()) || absolute.within(other.as_bytes())
            }) || inputs[..root_inputs].iter().any(|tree| {
                let entries = &tree.manifest().entries;
                // Identical mount-point directories are harmless. All
                // actual dynamic descendants need the ordinary root union.
                entries
                    .get(path)
                    .is_some_and(|entry| !matches!(entry, TreeEntry::Directory(_)))
                    || tree.manifest().contains_descendant(path)
            });
            if overlaps {
                layers.push(TreeLayer {
                    tree: component.id(),

                    source: None,
                    destination: Some(path.clone()),
                });
            } else {
                mounts.insert(absolute, component.id());
            }
            inputs.push(component.clone());
        }
        Ok((layers, mounts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{
        BlobRef, ContentId, MappedTree, TreeManifest, TreeMetadata, TreeRecipe,
        runtime_receipt::{
            ObservedPath,
            namespace::{ManifestNamespace, ManifestObject, NamespaceLookup},
        },
    };

    fn sample_generation() -> Result<(TreeManifest, BlobRef)> {
        let metadata = TreeMetadata::COMPILER_DIRECTORY;
        let path = |bytes: &[u8]| TreePath::new(bytes.to_vec());
        let blob = BlobRef {
            id: ContentId::of(b"system"),
            size: 6,
        };
        let file = TreeEntry::File {
            blob,
            metadata: TreeMetadata::compiler_file(0o644),
        };
        let mut entries = BTreeMap::new();
        for name in [
            b"usr".as_slice(),
            b"usr/lib",
            b"usr/include",
            b"usr/share",
            b"bin",
            b"usr/local",
        ] {
            entries.insert(path(name)?, TreeEntry::Directory(metadata));
        }
        for directory in ["usr/lib", "usr/include", "usr/share", "usr/local"] {
            for number in 0..128 {
                entries.insert(
                    path(format!("{directory}/file-{number}").as_bytes())?,
                    file.clone(),
                );
            }
        }
        entries.insert(
            path(b"usr/lib/tool-alias")?,
            TreeEntry::Hardlink(path(b"usr/lib/file-0")?),
        );
        entries.insert(
            path(b"bin/tool")?,
            TreeEntry::Symlink {
                target: b"/usr/lib/file-0".to_vec(),
                modified: metadata.modified,
            },
        );
        Ok((
            TreeManifest {
                root: metadata,
                entries,
            },
            blob,
        ))
    }

    #[test]
    fn published_components_are_resident_without_staging_their_bytes_again() -> Result<()> {
        let (generation, _) = sample_generation()?;
        let temp = tempfile::tempdir()?;
        let store = crate::build_runtime::NativeStore::open(&temp.path().join("store"))?;
        let bytes = store.stage(&b"system"[..])?;
        let _whole = store.publish_tree_pinned(&generation, vec![bytes])?;
        let mut groups = super::super::libraries::Groups::default();
        let layout = ImageLayout::publish(&generation, &mut groups)?;
        let retained = layout.retain(&store, &groups)?;
        let expected = std::iter::once(layout.residual)
            .chain(layout.components.values().copied())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            retained
                .iter()
                .map(|lease| lease.id())
                .collect::<BTreeSet<_>>(),
            expected
        );
        for id in expected {
            let lease = store
                .lookup_shared_tree(id)?
                .context("missing indexed component")?;
            assert!(lease.is_indexed());
            assert!(lease.holds_tree(id));
        }
        Ok(())
    }

    #[cfg(feature = "dist-server")]
    #[test]
    fn image_admission_is_compact_and_full_generation_remains_available() -> Result<()> {
        use super::super::{
            InstallationSource, Installations, ManagedEnvironment, prepare_generation,
        };
        let (generation, blob) = sample_generation()?;
        let temp = tempfile::tempdir()?;
        let store = crate::build_runtime::NativeStore::open(&temp.path().join("store"))?;
        let bytes = store.stage(&b"system"[..])?;
        let lease = store.publish_tree_pinned(&generation, vec![bytes])?;
        let id = lease.id();
        let mounted = Installations::describe(
            InstallationSource::Image {
                _root: std::fs::File::open(temp.path())?,
                lease,
            },
            BTreeSet::new(),
            BTreeMap::from([(
                TreePath::new(b"bin/tool".to_vec())?,
                crate::build_runtime::CompilerDriver::Gcc {
                    version: "16.2.0".to_owned(),
                    cxx: false,
                },
            )]),
            Some(&store),
            &BTreeMap::new(),
        )?;
        let environment = ManagedEnvironment::select(temp.path(), |_| Ok(Some(mounted.proof())))?
            .context("missing image environment")?;
        assert_eq!(environment.id(), id);
        assert_eq!(
            environment
                .compiler(std::path::Path::new("/bin/tool"))?
                .context("missing compiler role")?
                .digest,
            blob.id
        );
        let full = prepare_generation(&mounted.proof())?;
        assert_eq!(full.manifest(), &generation);
        let full_descriptor = mounted.library_files(&[id])?;
        assert!(mounted.encoded().metadata()?.len() < full_descriptor[0].metadata()?.len() / 4);
        Ok(())
    }

    #[test]
    fn original_image_paths_resolve_from_components_without_full_tree() -> Result<()> {
        let (generation, blob) = sample_generation()?;
        let layout = PreparedEnvironment::partition_fixture(&generation)?;
        for path in ["/bin/tool", "/usr/lib/file-0", "/usr/lib/tool-alias"] {
            assert_eq!(layout.file(std::path::Path::new(path))?, Some(blob));
        }
        assert_eq!(layout.file(std::path::Path::new("/usr/lib/missing"))?, None);
        Ok(())
    }

    #[test]
    fn independent_components_remain_mounts_when_another_component_has_dynamic_inputs() -> Result<()>
    {
        let (generation, blob) = sample_generation()?;
        let metadata = generation.root;
        let path = |bytes: &[u8]| TreePath::new(bytes.to_vec());
        let layout = PreparedEnvironment::partition_fixture(&generation)?;
        let mut dynamic = MappedTree::new(metadata);
        dynamic.add_bytes(
            path(b"usr/include/generated.h")?,
            b"header".to_vec(),
            TreeMetadata::compiler_file(0o644),
        )?;
        let source = dynamic.prepare()?;
        let mut inputs = vec![layout.residual().clone(), source.clone()];
        let (layers, mounts) = layout.apply(
            &mut inputs,
            &BTreeSet::from([BuildPath::new(b"/usr/share/output".to_vec())?]),
        )?;
        assert_eq!(inputs[1].id(), source.id());
        assert_eq!(
            mounts.keys().map(BuildPath::as_bytes).collect::<Vec<_>>(),
            [b"/usr/lib".as_slice()]
        );
        let recipe = TreeRecipe {
            directories: metadata,
            layers,
            hardlinks: BTreeSet::new(),
        };
        let root = recipe.compose_prepared(&inputs)?;
        assert!(!root.entries.contains_key(b"usr/lib/file-0".as_slice()));
        assert!(root.entries.contains_key(b"usr/include/file-0".as_slice()));
        assert!(
            root.entries
                .contains_key(b"usr/include/generated.h".as_slice())
        );
        assert!(root.entries.contains_key(b"usr/share/file-0".as_slice()));
        assert!(root.entries.contains_key(b"usr/local/file-0".as_slice()));
        let mounted = mounts
            .into_iter()
            .map(|(path, id)| {
                Ok((
                    path,
                    inputs
                        .iter()
                        .find(|tree| tree.id() == id)
                        .context("missing component")?
                        .manifest(),
                ))
            })
            .collect::<Result<_>>()?;
        let namespace = ManifestNamespace::new(&root, mounted)?;
        assert!(
            matches!(namespace.resolve(&ObservedPath::new(b"/bin/tool".to_vec())?, true)?, NamespaceLookup::Present { object: ManifestObject::Entry(TreeEntry::File { blob: found, .. }), .. } if *found == blob)
        );
        Ok(())
    }
}
