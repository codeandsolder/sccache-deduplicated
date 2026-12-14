//! Portable manifests for normalized Unix build trees. Each file references
//! the very same content store used by compiler results. No archive encoding
//! or host storage path participates in tree identity.

use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

#[cfg(all(target_os = "linux", any(feature = "store", feature = "mapping")))]
use crate::identity::typed_digest;
use crate::{BlobRef, ContentId};

/// Identity of a complete tree, including its directory and inode metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TreeId(#[serde(with = "serde_bytes")] pub [u8; 32]);

// Keep construction and wire decoding coupled to the path type's own
// validation, so neither kind can accidentally derive unchecked decoding.
macro_rules! validated_path {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
        #[serde(transparent)]
        pub struct $name(#[serde(with = "serde_bytes")] Vec<u8>);

        impl $name {
            /// Construct an exact canonical path.
            ///
            /// # Errors
            /// Returns an error when the path violates the type's invariants.
            pub fn new(bytes: Vec<u8>) -> anyhow::Result<Self> {
                let path = Self(bytes);
                path.validate()?;
                Ok(path)
            }

            #[must_use = "these bytes identify the exact path"]
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                Self::new(<serde_bytes::ByteBuf as serde::Deserialize>::deserialize(deserializer)?.into_vec())
                    .map_err(serde::de::Error::custom)
            }
        }
    };
}

pub(crate) use validated_path;

validated_path!(
    /// An exact relative POSIX path encoded as bytes, without traversal or
    /// ambiguous spellings. Non-UTF-8 filenames are supported.
    ///
    /// # Examples
    ///
    /// ```
    /// use sccache_build::TreePath;
    ///
    /// let path = TreePath::new(b"lib/obj-\xff.o".to_vec())?;
    /// assert_eq!(path.as_bytes(), b"lib/obj-\xff.o");
    /// assert!(TreePath::new(b"/lib/object.o".to_vec()).is_err());
    /// assert!(TreePath::new(b"lib/../object.o".to_vec()).is_err());
    /// assert!(TreePath::new(b"lib//object.o".to_vec()).is_err());
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    TreePath
);

impl std::borrow::Borrow<[u8]> for TreePath {
    fn borrow(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl TreePath {
    pub(crate) fn validate(&self) -> Result<()> {
        Self::validate_bytes(&self.0)
    }

    pub(crate) fn validate_bytes(bytes: &[u8]) -> Result<()> {
        ensure!(
            !bytes.contains(&0)
                && bytes
                    .split(|&byte| byte == b'/')
                    .all(|part| { !part.is_empty() && part != b"." && part != b".." }),
            "invalid relative tree path"
        );
        Ok(())
    }

    /// Relative spelling strictly beneath an ancestor; the ancestor itself
    /// and adjacent names with a common byte prefix are not descendants.
    pub(crate) fn relative_to<'a>(&'a self, ancestor: &Self) -> Option<&'a [u8]> {
        self.as_bytes()
            .strip_prefix(ancestor.as_bytes())?
            .strip_prefix(b"/")
    }

    /// The matching contiguous range in a byte-ordered tree map. Return the
    /// original key, value and path relative to the selected directory.
    pub(crate) fn descendants<'a, K: Ord + std::borrow::Borrow<[u8]>, V>(
        &self,
        entries: &'a BTreeMap<K, V>,
    ) -> impl Iterator<Item = (&'a K, &'a V, &'a [u8])> {
        let prefix = [self.as_bytes(), b"/"].concat();
        entries
            .range::<[u8], _>((
                std::ops::Bound::Included(prefix.as_slice()),
                std::ops::Bound::Unbounded,
            ))
            .map_while(move |(path, entry)| {
                path.borrow()
                    .strip_prefix(prefix.as_slice())
                    .map(|relative| (path, entry, relative))
            })
    }

    /// Compose two relative paths without changing their byte spelling.
    pub(crate) fn join(&self, relative: &[u8]) -> Result<Self> {
        Self::new([self.as_bytes(), b"/", relative].concat())
    }

    /// Split into the parent (empty bytes for the root) and basename.
    pub(crate) fn parent_and_name(&self) -> (&[u8], &[u8]) {
        let bytes = self.as_bytes();
        self.ancestors().next().map_or((&b""[..], bytes), |parent| {
            (parent, &bytes[parent.len() + 1..])
        })
    }

    /// Directory prefixes from the immediate parent to the top-level
    /// directory. A validated path's prefixes are valid paths as well.
    pub(crate) fn ancestors(&self) -> impl Iterator<Item = &[u8]> {
        self.0
            .iter()
            .enumerate()
            .rev()
            .filter_map(|(index, &byte)| (byte == b'/').then_some(&self.0[..index]))
    }
}

/// Explicit Unix modification timestamp. Access time is normalized to this
/// timestamp when materializing; creation and change times are not portable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeTimestamp {
    pub seconds: i64,
    pub nanoseconds: u32,
}

impl TreeTimestamp {
    /// Stable inode timestamp used by compiler and toolchain snapshots.
    /// Independent of the compilation clock and the caller's file age.
    pub const COMPILER: Self = Self {
        seconds: 1_153_704_088,
        nanoseconds: 0,
    };

    fn validate(self) -> Result<()> {
        ensure!(self.nanoseconds < 1_000_000_000, "invalid tree timestamp");
        Ok(())
    }
}

/// Permissions and modification time of a regular file or directory.
///
/// The sandbox establishes ownership. Set-ID files are forbidden; this is
/// a build-tree representation, not a general privileged filesystem backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeMetadata {
    pub mode: u32,
    pub modified: TreeTimestamp,
}

impl TreeMetadata {
    pub const COMPILER_DIRECTORY: Self = Self {
        mode: 0o755,
        modified: TreeTimestamp::COMPILER,
    };

    /// Readable provisional inode for a directory-only membership witness.
    /// Distinct from normalized compiler files, including empty inputs.
    pub const MEMBERSHIP_FILE: Self = Self {
        mode: 0o400,
        modified: TreeTimestamp::COMPILER,
    };

    #[must_use = "use the normalized compiler file metadata for the snapshot"]
    pub const fn compiler_file(mode: u32) -> Self {
        Self {
            mode: if mode & 0o100 == 0 { 0o644 } else { 0o755 },
            modified: TreeTimestamp::COMPILER,
        }
    }

    pub(crate) fn validate(self) -> Result<()> {
        ensure!(self.mode & !0o1777 == 0, "unsupported build tree mode");
        self.modified.validate()
    }
}

/// Every parent directory must be declared explicitly. A hardlink names an
/// actual regular-file or symlink inode, not another hardlink or a directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TreeEntry {
    Directory(TreeMetadata),
    File {
        blob: BlobRef,
        metadata: TreeMetadata,
    },
    Symlink {
        #[serde(with = "serde_bytes")]
        target: Vec<u8>,
        modified: TreeTimestamp,
    },
    Hardlink(TreePath),
}

/// A normalized Unix tree.
///
/// All paths, metadata and symlink bytes are inputs to its identity. Ownership, ACLs and extended attributes are intentionally
/// outside this contract and must be controlled by the environment recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeManifest {
    pub root: TreeMetadata,
    pub entries: BTreeMap<TreePath, TreeEntry>,
}

/// Independent immutable directory components and the remaining root.
///
/// Component roots remain directories in the residual namespace. No hardlink
/// equivalence crosses a component boundary; symlink targets retain their
/// literal spelling and may traverse the complete execution namespace.
pub struct TreePartition {
    pub residual: TreeManifest,
    pub components: BTreeMap<TreePath, TreeManifest>,
}

impl TreePartition {
    /// Select maximal eligible directories, without splitting any hardlink
    /// class. Small or cross-linked directories stay in the residual root.
    ///
    /// # Errors
    /// Invalid input topology or inconsistent component placement.
    pub fn new(
        tree: &TreeManifest,
        eligible: impl Fn(&TreePath) -> bool,
        minimum_entries: usize,
    ) -> Result<Self> {
        use std::collections::BTreeSet;
        let mut blocked = BTreeSet::new();
        let mut sizes = BTreeMap::<&[u8], usize>::new();
        for (path, entry) in &tree.entries {
            for ancestor in path.ancestors() {
                *sizes.entry(ancestor).or_default() += 1;
            }
            if let TreeEntry::Hardlink(target) = entry {
                for (member, other) in [(path, target), (target, path)] {
                    for ancestor in member.ancestors() {
                        if !other
                            .as_bytes()
                            .strip_prefix(ancestor)
                            .is_some_and(|tail| tail.starts_with(b"/"))
                        {
                            blocked.insert(ancestor);
                        }
                    }
                }
            }
        }
        let mut residual = TreeManifest {
            root: tree.root,
            entries: BTreeMap::new(),
        };
        let mut components = BTreeMap::<TreePath, TreeManifest>::new();
        for (path, entry) in &tree.entries {
            if let Some(ancestor) = path
                .ancestors()
                .find(|ancestor| components.contains_key(*ancestor))
            {
                let component = components
                    .get_mut(ancestor)
                    .context("missing selected component")?;
                let relative = TreePath::new(path.as_bytes()[ancestor.len() + 1..].to_vec())?;
                let entry = if let TreeEntry::Hardlink(target) = entry {
                    let relative = target
                        .as_bytes()
                        .strip_prefix(ancestor)
                        .and_then(|tail| tail.strip_prefix(b"/"))
                        .context("hardlink crosses selected component boundary")?;
                    TreeEntry::Hardlink(TreePath::new(relative.to_vec())?)
                } else {
                    entry.clone()
                };
                component.entries.insert(relative, entry);
                continue;
            }
            residual.entries.insert(path.clone(), entry.clone());
            if let TreeEntry::Directory(metadata) = entry
                && eligible(path)
                && !blocked.contains(path.as_bytes())
                && sizes.get(path.as_bytes()).copied().unwrap_or_default() >= minimum_entries
            {
                components.insert(
                    path.clone(),
                    TreeManifest {
                        root: *metadata,
                        entries: BTreeMap::new(),
                    },
                );
            }
        }
        Ok(Self {
            residual,
            components,
        })
    }
}

impl TreeManifest {
    /// Canonical metadata for a generated compiler artifact tree. The actual
    /// captured topology and all content references remain unchanged. Apply
    /// only after verifying immutable inputs against their exact baseline.
    #[cfg(all(target_os = "linux", feature = "store"))]
    pub(crate) fn normalize_generated_metadata(&mut self) {
        self.root = TreeMetadata::COMPILER_DIRECTORY;
        for entry in self.entries.values_mut() {
            match entry {
                TreeEntry::Directory(metadata) => *metadata = TreeMetadata::COMPILER_DIRECTORY,
                TreeEntry::File { metadata, .. } => {
                    *metadata = TreeMetadata::compiler_file(metadata.mode);
                }
                TreeEntry::Symlink { modified, .. } => *modified = TreeTimestamp::COMPILER,
                TreeEntry::Hardlink(_) => {}
            }
        }
    }

    /// Whether this directory has any entries strictly below it.
    #[must_use = "detects dynamic inputs under an immutable component"]
    pub fn contains_descendant(&self, path: &TreePath) -> bool {
        path.descendants(&self.entries).next().is_some()
    }

    /// Test whether a path or anything beneath it is present without
    /// traversing unrelated entries of the immutable namespace.
    #[must_use = "detects overlap with an admitted input"]
    pub fn contains_path_or_descendant(&self, path: &TreePath) -> bool {
        self.entries.contains_key(path) || self.contains_descendant(path)
    }

    /// Iterate immediate children by seeking past entire descendant ranges.
    ///
    /// The empty parent denotes the root. No per-directory index is required.
    pub(crate) fn direct_children<'a>(
        &'a self,
        parent: &[u8],
    ) -> impl Iterator<Item = (&'a TreePath, &'a TreeEntry)> + 'a {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let prefix = if parent.is_empty() {
            Vec::new()
        } else {
            [parent, b"/"].concat()
        };
        let mut cursor = prefix.clone();
        let mut inclusive = true;
        std::iter::from_fn(move || {
            loop {
                let start = if inclusive {
                    Included(cursor.as_slice())
                } else {
                    Excluded(cursor.as_slice())
                };
                let (key, entry) = self.entries.range::<[u8], _>((start, Unbounded)).next()?;
                let name = key.as_bytes().strip_prefix(prefix.as_slice())?;
                if let Some(slash) = name.iter().position(|byte| *byte == b'/') {
                    // A descendant range is contiguous, but direct siblings
                    // with names sorting before '/' must not be skipped.
                    cursor = [&prefix[..], &name[..slash], b"0"].concat();
                    inclusive = true;
                    continue;
                }
                cursor = key.as_bytes().to_vec();
                inclusive = false;
                return Some((key, entry));
            }
        })
    }

    /// Check topology and metadata, including all deserialized paths.
    ///
    /// # Errors
    /// Returns an error for invalid paths, missing parents, unsupported
    /// permissions, invalid hardlinks or inconsistent content lengths.
    pub fn validate(&self) -> Result<()> {
        self.blobs()?;
        Ok(())
    }

    /// Validate topology and metadata and collect the unique file content closure.
    ///
    /// # Errors
    /// Returns an error for invalid topology, metadata or conflicting content lengths.
    pub fn blobs(&self) -> Result<BTreeMap<ContentId, u64>> {
        self.blobs_with_links(|_, _| {})
    }

    fn blobs_with_links(
        &self,
        link: impl FnMut(&TreePath, &TreePath),
    ) -> Result<BTreeMap<ContentId, u64>> {
        let mut blobs = BTreeMap::new();
        self.collect_validated_blobs_with_links(
            |id, size| {
                if let Some(previous) = blobs.insert(id, size) {
                    ensure!(previous == size, "inconsistent tree content length");
                }
                Ok(())
            },
            link,
        )?;
        Ok(blobs)
    }

    pub(crate) fn collect_validated_blobs(
        &self,
        insert: impl FnMut(ContentId, u64) -> Result<()>,
    ) -> Result<()> {
        self.collect_validated_blobs_with_links(insert, |_, _| {})
    }

    fn collect_validated_blobs_with_links(
        &self,
        mut insert: impl FnMut(ContentId, u64) -> Result<()>,
        mut link: impl FnMut(&TreePath, &TreePath),
    ) -> Result<()> {
        self.root.validate()?;
        for (path, entry) in &self.entries {
            path.validate()?;
            if let Some(parent) = path.ancestors().next() {
                ensure!(
                    matches!(self.entries.get(parent), Some(TreeEntry::Directory(_))),
                    "tree entry does not have a declared directory parent"
                );
            }
            match entry {
                TreeEntry::Directory(metadata) => metadata.validate()?,
                TreeEntry::File { blob, metadata } => {
                    metadata.validate()?;
                    insert(blob.id, blob.size)?;
                }
                TreeEntry::Symlink { target, modified } => {
                    ensure!(
                        !target.is_empty() && !target.contains(&0),
                        "invalid symbolic link target"
                    );
                    modified.validate()?;
                }
                TreeEntry::Hardlink(target) => {
                    target.validate()?;
                    ensure!(
                        matches!(
                            self.entries.get(target),
                            Some(TreeEntry::File { .. } | TreeEntry::Symlink { .. })
                        ),
                        "hardlink must refer directly to a regular file or symlink"
                    );
                    link(target, path);
                }
            }
        }
        Ok(())
    }

    /// Derive a stable identity for a valid normalized tree.
    ///
    /// # Errors
    /// Returns an error for an invalid tree or serialization failure.
    pub fn id(&self) -> Result<TreeId> {
        Ok(self.identity_and_blobs()?.0)
    }

    /// Derive the tree identity and its validated content closure in one operation.
    ///
    /// # Errors
    /// Returns an error for an invalid tree or serialization failure.
    pub fn identity_and_blobs(&self) -> Result<(TreeId, BTreeMap<ContentId, u64>)> {
        let (id, blobs, _) = self.identity_blobs_and_size()?;
        Ok((id, blobs))
    }

    pub(crate) fn identity_blobs_and_size(
        &self,
    ) -> Result<(TreeId, BTreeMap<ContentId, u64>, u64)> {
        let blobs = self.blobs()?;
        let (digest, size) =
            sccache_binary_codec::encoding().digest_with_size(b"sccache-tree-v1\0", self)?;
        Ok((TreeId(digest), blobs, size))
    }

    /// Index hardlink aliases in an existing manifest without resolving
    /// unrelated paths. Normally built during the identity/closure traversal.
    #[must_use = "the index contains the existing inode equivalences"]
    pub fn hardlink_index(&self) -> BTreeMap<TreePath, Vec<TreePath>> {
        let mut links = BTreeMap::<_, Vec<_>>::new();
        for (path, entry) in &self.entries {
            if let TreeEntry::Hardlink(target) = entry {
                links.entry(target.clone()).or_default().push(path.clone());
            }
        }
        links
    }

    /// Retain the complete equivalence class of every observed hardlink
    /// inode. Look up only selected paths and their actual aliases.
    pub fn retain_linked_paths(
        &self,
        links: &BTreeMap<TreePath, Vec<TreePath>>,
        content: &mut std::collections::BTreeSet<TreePath>,
        topology: &std::collections::BTreeSet<TreePath>,
    ) {
        if links.is_empty() {
            return;
        }
        let targets = content
            .union(topology)
            .filter_map(|path| {
                let (path, entry) = self.entries.get_key_value(path)?;
                let target = match entry {
                    TreeEntry::Hardlink(target) => target,
                    _ => path,
                };
                links.get_key_value(target)
            })
            .map(|(target, _)| target)
            .collect::<std::collections::BTreeSet<_>>();
        for target in targets {
            content.insert(target.clone());
            content.extend(links[target].iter().cloned());
        }
    }

    /// Index aliases during the existing identity/closure traversal.
    #[cfg(all(target_os = "linux", any(feature = "store", feature = "mapping")))]
    pub(crate) fn identity_and_blobs_with_links(
        &self,
        links: &mut BTreeMap<TreePath, Vec<TreePath>>,
    ) -> Result<(TreeId, BTreeMap<ContentId, u64>)> {
        let blobs = self.blobs_with_links(|target, alias| {
            links.entry(target.clone()).or_default().push(alias.clone());
        })?;
        Ok((TreeId(typed_digest(b"sccache-tree-v1\0", self)?), blobs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> TreeMetadata {
        TreeMetadata {
            mode: 0o755,
            modified: TreeTimestamp {
                seconds: 1,
                nanoseconds: 0,
            },
        }
    }

    #[test]
    fn partition_preserves_hardlink_classes_and_exact_reconstruction() -> Result<()> {
        let metadata = TreeMetadata::COMPILER_DIRECTORY;
        let path = |bytes: &[u8]| TreePath::new(bytes.to_vec());
        let file = TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(b"compiler"),
                size: 8,
            },
            metadata: TreeMetadata::compiler_file(0o755),
        };
        let tree = TreeManifest {
            root: metadata,
            entries: BTreeMap::from([
                (path(b"etc")?, TreeEntry::Directory(metadata)),
                (
                    path(b"etc/cross")?,
                    TreeEntry::Hardlink(path(b"usr/lib/cross")?),
                ),
                (path(b"usr")?, TreeEntry::Directory(metadata)),
                (path(b"usr/bin")?, TreeEntry::Directory(metadata)),
                (path(b"usr/bin/tool")?, file.clone()),
                (
                    path(b"usr/bin/tool-alias")?,
                    TreeEntry::Hardlink(path(b"usr/bin/tool")?),
                ),
                (path(b"usr/bin-other")?, file.clone()),
                (path(b"usr/lib")?, TreeEntry::Directory(metadata)),
                (path(b"usr/lib/cross")?, file.clone()),
                (
                    path(b"usr/lib/independent")?,
                    TreeEntry::Directory(metadata),
                ),
                (path(b"usr/lib/independent/file")?, file),
                (
                    path(b"usr/lib/independent/link")?,
                    TreeEntry::Symlink {
                        target: b"../../bin/tool".to_vec(),
                        modified: metadata.modified,
                    },
                ),
                (path(b"usr/local")?, TreeEntry::Directory(metadata)),
                (
                    path(b"usr/local/wrapper")?,
                    TreeEntry::Symlink {
                        target: b"/usr/bin/tool".to_vec(),
                        modified: metadata.modified,
                    },
                ),
            ]),
        };
        let partition = TreePartition::new(
            &tree,
            |path| {
                path.as_bytes().starts_with(b"usr/") && !path.as_bytes().starts_with(b"usr/local")
            },
            1,
        )?;
        assert_eq!(
            partition.components.keys().cloned().collect::<Vec<_>>(),
            [path(b"usr/bin")?, path(b"usr/lib/independent")?]
        );
        let residual = partition.residual.id()?;
        let mut recipe = crate::TreeRecipe::union(metadata, [residual]);
        let mut packages = BTreeMap::from([(residual, &partition.residual)]);
        for (mount, component) in &partition.components {
            let id = component.id()?;
            packages.insert(id, component);
            recipe.layers.push(crate::TreeLayer {
                tree: id,
                kind: crate::TreeLayerKind::Immutable,
                source: None,
                destination: Some(mount.clone()),
            });
        }
        assert_eq!(recipe.compose(&packages)?, tree);
        Ok(())
    }

    #[test]
    fn observed_inode_closure_retains_only_selected_alias_groups() -> Result<()> {
        use std::collections::BTreeSet;
        let path = |name: &str| TreePath::new(name.as_bytes().to_vec());
        let names = |paths: &[&str]| {
            paths
                .iter()
                .map(|name| path(name))
                .collect::<Result<BTreeSet<_>>>()
        };
        let regular = TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(b"same bytes"),
                size: 10,
            },
            metadata: TreeMetadata::compiler_file(0o644),
        };
        let root = TreeManifest {
            root: metadata(),
            entries: BTreeMap::from([
                (path("first")?, regular.clone()),
                (path("first-alias")?, TreeEntry::Hardlink(path("first")?)),
                (path("first-other")?, TreeEntry::Hardlink(path("first")?)),
                (path("second")?, regular.clone()),
                (path("second-alias")?, TreeEntry::Hardlink(path("second")?)),
                (path("unlinked")?, regular),
                (
                    path("sym")?,
                    TreeEntry::Symlink {
                        target: b"first".to_vec(),
                        modified: TreeTimestamp::COMPILER,
                    },
                ),
                (path("sym-alias")?, TreeEntry::Hardlink(path("sym")?)),
            ]),
        };
        root.validate()?;
        let links = root.hardlink_index();
        let mut content = names(&["first-alias", "unlinked"])?;
        root.retain_linked_paths(&links, &mut content, &names(&["sym-alias", "missing"])?);
        assert_eq!(
            content,
            names(&[
                "first",
                "first-alias",
                "first-other",
                "unlinked",
                "sym",
                "sym-alias"
            ])?
        );
        let mut content = BTreeSet::new();
        root.retain_linked_paths(&links, &mut content, &names(&["second"])?);
        assert_eq!(content, names(&["second", "second-alias"])?);
        Ok(())
    }

    #[test]
    fn path_overlap_does_not_match_adjacent_names() -> Result<()> {
        let path = |bytes: &[u8]| TreePath::new(bytes.to_vec());
        let tree = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([
                (
                    path(b"usr")?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                ),
                (
                    path(b"usr/lib")?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                ),
                (
                    path(b"usr/libexec")?,
                    TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY),
                ),
            ]),
        };
        assert!(tree.contains_path_or_descendant(&path(b"usr")?));
        assert!(tree.contains_path_or_descendant(&path(b"usr/lib")?));
        assert!(!tree.contains_path_or_descendant(&path(b"us")?));
        assert!(!tree.contains_path_or_descendant(&path(b"usr/li")?));
        assert!(!tree.contains_path_or_descendant(&path(b"usr/lib/missing")?));
        Ok(())
    }

    #[test]
    fn validates_paths_even_after_deserialization() -> Result<()> {
        for invalid in [
            b"".as_slice(),
            b"/a",
            b"a/../b",
            b"a//b",
            b"a/.",
            b"a/",
            b"a\0b",
        ] {
            assert!(TreePath::new(invalid.to_vec()).is_err());
            let raw = sccache_binary_codec::encoding().encode(&invalid.to_vec())?;
            assert!(
                sccache_binary_codec::encoding()
                    .decode::<TreePath>(&raw)
                    .is_err()
            );
            let tree = TreeManifest {
                root: metadata(),
                entries: BTreeMap::from([(
                    TreePath(invalid.to_vec()),
                    TreeEntry::Directory(metadata()),
                )]),
            };
            assert!(tree.id().is_err());
            assert!(tree.blobs().is_err());
        }
        for valid in [b"ordinary/path".as_slice(), b"non-utf8/\xff"] {
            let path = TreePath::new(valid.to_vec())?;
            let encoded = sccache_binary_codec::encoding().encode(&path)?;
            assert_eq!(
                encoded,
                sccache_binary_codec::encoding().encode(&valid.to_vec())?
            );
            assert_eq!(
                sccache_binary_codec::encoding().decode::<TreePath>(&encoded)?,
                path
            );
        }
        Ok(())
    }

    #[test]
    fn subtree_boundaries_preserve_exact_path_bytes() -> Result<()> {
        let anchor = TreePath::new(b"a".to_vec())?;
        let child = TreePath::new(b"a/\xff/nested".to_vec())?;
        let sibling = TreePath::new(b"a-b/nested".to_vec())?;
        let neighbor = TreePath::new(b"ab/nested".to_vec())?;
        assert_eq!(child.relative_to(&anchor), Some(b"\xff/nested".as_slice()));
        assert_eq!(anchor.relative_to(&anchor), None);
        assert_eq!(sibling.relative_to(&anchor), None);
        assert_eq!(neighbor.relative_to(&anchor), None);
        assert_eq!(anchor.join(b"\xff/nested")?, child);
        assert!(anchor.join(b"../escape").is_err());
        assert_eq!(
            child.ancestors().collect::<Vec<_>>(),
            vec![b"a/\xff".as_slice(), b"a"]
        );
        let entries = BTreeMap::from([
            (anchor.clone(), 1),
            (sibling, 2),
            (neighbor, 3),
            (child.clone(), 4),
        ]);
        assert_eq!(
            anchor.descendants(&entries).collect::<Vec<_>>(),
            vec![(&child, &4, b"\xff/nested".as_slice())],
        );
        let borrowed: BTreeMap<&[u8], _> = entries
            .iter()
            .map(|(path, value)| (path.as_bytes(), *value))
            .collect();
        assert_eq!(
            anchor
                .descendants(&borrowed)
                .map(|(_, value, path)| (*value, path))
                .collect::<Vec<_>>(),
            vec![(4, b"\xff/nested".as_slice())],
        );
        Ok(())
    }

    #[test]
    fn rejects_non_directory_parents_and_invalid_hardlink_targets() -> Result<()> {
        let a = TreePath::new(b"a".to_vec())?;
        let child = TreePath::new(b"a/b".to_vec())?;
        let mut tree = TreeManifest {
            root: metadata(),
            entries: BTreeMap::from([
                (
                    a.clone(),
                    TreeEntry::Symlink {
                        target: b"/etc".to_vec(),
                        modified: metadata().modified,
                    },
                ),
                (child.clone(), TreeEntry::Directory(metadata())),
            ]),
        };
        assert!(tree.id().is_err());
        assert!(tree.blobs().is_err());
        tree.entries.remove(&child);
        let alias = TreePath::new(b"alias".to_vec())?;
        tree.entries
            .insert(alias.clone(), TreeEntry::Hardlink(a.clone()));
        tree.validate()?;
        tree.entries
            .insert(a.clone(), TreeEntry::Directory(metadata()));
        assert!(tree.id().is_err());
        assert!(tree.blobs().is_err());
        tree.entries.insert(a, TreeEntry::Hardlink(alias));
        assert!(tree.id().is_err());
        assert!(tree.blobs().is_err());
        Ok(())
    }
}
