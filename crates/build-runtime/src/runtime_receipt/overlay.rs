//! Runtime overlay topology. Changes affect provenance as well as existence:
//! renaming a caller directory does not turn its undiscovered children into
//! scratch, whereas creating a new directory does.
use super::{
    ObservedPath,
    namespace::{
        ManifestNamespace, ManifestObject, NamespaceEntry, NamespaceLookup, ResolutionPolicy,
        child, parent, resolve_path,
    },
};
use crate::{BuildPath, TreeEntry};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PathKind {
    Directory,
    File,
    CharacterDevice,
    Fifo,
    Socket,
    Symlink(Vec<u8>),
    MagicLink(Vec<u8>),
    /// A procfs descriptor link to a kernel object with no pathname.
    AnonymousLink(Vec<u8>),
    /// A descriptor referring to a regular execution resource outside the
    /// mounted namespace, e.g. the declared stdin blob. The readlink text
    /// is not a path that can be resolved from the sandbox root.
    ExternalFileLink(Vec<u8>),
    /// A descriptor magic link to a previously observed open, regardless of
    /// whether that inode still has a directory entry.
    DescriptorLink {
        target: Vec<u8>,
        opened: u64,
    },
}

impl PathKind {
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        feature = "normalized-discovery",
        feature = "mapping",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn anonymous_link(target: Vec<u8>) -> Option<Self> {
        Self::anonymous_target(&target).map(|_| Self::AnonymousLink(target))
    }

    fn anonymous_target(target: &[u8]) -> Option<Self> {
        let numbered = |prefix: &[u8]| {
            target
                .strip_prefix(prefix)
                .and_then(|bytes| bytes.strip_suffix(b"]"))
                .is_some_and(|bytes| !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit))
        };
        if numbered(b"pipe:[") {
            Some(Self::Fifo)
        } else if numbered(b"socket:[") {
            Some(Self::Socket)
        } else if target
            .strip_prefix(b"anon_inode:")
            .is_some_and(|name| !name.is_empty() && !name.contains(&0))
        {
            Some(Self::File)
        } else {
            None
        }
    }

    #[cfg(all(
        test,
        target_os = "linux",
        feature = "mapping",
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn validate_kernel_entry(&self, path: &BuildPath) -> Result<()> {
        match self {
            Self::MagicLink(target) => {
                ensure!(
                    super::kernel::process_link_name(path),
                    "unmodeled kernel magic link"
                );
                ObservedPath::new(target.clone())?;
            }
            Self::ExternalFileLink(target) => ensure!(
                super::kernel::descriptor_link_name(path)
                    && target.starts_with(b"/")
                    && !target.contains(&0),
                "invalid external file descriptor link"
            ),
            Self::AnonymousLink(target) => ensure!(
                super::kernel::descriptor_link_name(path)
                    && Self::anonymous_target(target).is_some(),
                "invalid anonymous kernel descriptor link"
            ),
            Self::DescriptorLink { target, .. } => ensure!(
                (super::kernel::descriptor_link_name(path)
                    || super::kernel::executable_link_name(path))
                    && !target.is_empty()
                    && !target.contains(&0),
                "invalid observed descriptor link"
            ),
            Self::Symlink(target) => ensure!(
                !target.is_empty() && !target.contains(&0),
                "invalid kernel symlink"
            ),
            Self::Directory | Self::File | Self::CharacterDevice | Self::Fifo | Self::Socket => {}
        }
        Ok(())
    }

    fn from_manifest(object: ManifestObject<'_>) -> Result<Self> {
        match object {
            ManifestObject::Directory(_) | ManifestObject::Entry(TreeEntry::Directory(_)) => {
                Ok(Self::Directory)
            }
            ManifestObject::Entry(TreeEntry::File { .. }) => Ok(Self::File),
            ManifestObject::Entry(TreeEntry::Symlink { target, .. }) => {
                Ok(Self::Symlink(target.clone()))
            }
            ManifestObject::Entry(TreeEntry::Hardlink(_)) => {
                anyhow::bail!("unresolved manifest hardlink")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Inode {
    Immutable(BuildPath),
    Generated {
        birth: Option<BuildPath>,
        generation: usize,
    },
    KernelDescriptor(Vec<u8>),
    #[cfg(target_os = "linux")]
    DescriptorAlias {
        path: BuildPath,
        referent: Box<RuntimeNode>,
    },
}

/// A current name's original caller coordinate (if any) and actual type.
/// Hardlinked names retain a shared inode identity even after a rename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeNode {
    pub origin: Option<BuildPath>,
    pub kind: PathKind,
    inode: Inode,
    // The procfs descriptor spelling is not an ordinary namespace path.
    descriptor_spelling: Option<Vec<u8>>,
}

/// The numbers visible to the compiler, never raw worker-local routing
/// keys. The full 64-bit device value is encoded using Linux `dev_t`.
#[cfg(all(
    target_os = "linux",
    feature = "mapping",
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LogicalIdentity {
    pub device: u64,
    pub inode: u64,
    pub anonymous: bool,
    pub directory: bool,
}

#[cfg(all(
    target_os = "linux",
    feature = "mapping",
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn digest_number(digest: &blake3::Hasher) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&digest.finalize().as_bytes()[..8]);
    u64::from_le_bytes(bytes)
}

#[cfg(all(
    target_os = "linux",
    feature = "mapping",
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn logical_identity(
    group: Option<&[u8]>,
    birth: Option<&BuildPath>,
    generation: Option<usize>,
) -> Result<LogicalIdentity> {
    let mut dev = blake3::Hasher::new_derive_key("sccache logical filesystem device v1");
    if let Some(group) = group {
        dev.update(b"tree");
        dev.update(group);
    } else {
        dev.update(b"anonymous");
    }
    let device = digest_number(&dev).max(1);
    let mut ino = blake3::Hasher::new_derive_key("sccache logical filesystem inode v2");
    ino.update(&device.to_le_bytes());
    if let Some(generation) = generation {
        ino.update(b"allocated");
        ino.update(&u64::try_from(generation)?.to_le_bytes());
    } else {
        ino.update(b"admitted");
        if let Some(path) = birth {
            ino.update(path.as_bytes());
        }
    }
    Ok(LogicalIdentity {
        device,
        inode: digest_number(&ino).max(2),
        anonymous: group.is_none(),
        directory: false,
    })
}

impl RuntimeNode {
    pub(super) fn same_inode(&self, other: &Self) -> bool {
        self.inode == other.inode
    }

    #[cfg(all(
        target_os = "linux",
        feature = "mapping",
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn resolved_spelling<'a>(&'a self, path: &'a BuildPath) -> &'a [u8] {
        self.descriptor_spelling
            .as_deref()
            .unwrap_or(path.as_bytes())
    }
}

impl NamespaceEntry for PathKind {
    fn is_directory(&self) -> bool {
        matches!(self, Self::Directory)
    }

    fn symlink_target(&self) -> Option<&[u8]> {
        match self {
            Self::Symlink(target)
            | Self::MagicLink(target)
            | Self::AnonymousLink(target)
            | Self::ExternalFileLink(target)
            | Self::DescriptorLink { target, .. } => Some(target),
            _ => None,
        }
    }

    fn is_magic_link(&self) -> bool {
        matches!(
            self,
            Self::MagicLink(_)
                | Self::AnonymousLink(_)
                | Self::ExternalFileLink(_)
                | Self::DescriptorLink { .. }
        )
    }

    fn direct_target(&self) -> Option<Self> {
        match self {
            Self::AnonymousLink(target) => Self::anonymous_target(target),
            Self::DescriptorLink { .. } | Self::ExternalFileLink(_) => Some(Self::File),
            _ => None,
        }
    }
}

impl NamespaceEntry for RuntimeNode {
    fn is_directory(&self) -> bool {
        self.kind.is_directory()
    }

    fn symlink_target(&self) -> Option<&[u8]> {
        self.kind.symlink_target()
    }

    fn is_magic_link(&self) -> bool {
        self.kind.is_magic_link()
    }

    fn direct_target(&self) -> Option<Self> {
        #[cfg(target_os = "linux")]
        if let (PathKind::DescriptorLink { target, .. }, Inode::DescriptorAlias { referent, .. }) =
            (&self.kind, &self.inode)
        {
            let mut node = (**referent).clone();
            node.descriptor_spelling = Some(target.clone());
            return Some(node);
        }
        let (PathKind::AnonymousLink(target) | PathKind::ExternalFileLink(target)) = &self.kind
        else {
            return None;
        };
        Some(Self {
            origin: None,
            kind: self.kind.direct_target()?,
            inode: Inode::KernelDescriptor(target.clone()),
            descriptor_spelling: matches!(self.kind, PathKind::ExternalFileLink(_))
                .then(|| target.clone()),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum PathState {
    Present(RuntimeNode),
    /// The missing name would have been inherited from this original
    /// immutable coordinate if it had been admitted before execution.
    CallerAbsent(BuildPath),
    /// The name is absent because the execution itself created or removed
    /// its containing namespace. The caller cannot supply this name.
    PrivateAbsent,
}

enum Change {
    Create {
        path: BuildPath,
        node: RuntimeNode,
    },
    Remove(BuildPath),
    Rename {
        source: BuildPath,
        destination: BuildPath,
        exchange: bool,
    },
}

/// Ordered, lazy namespace replay. Directory moves rebase lookups, not
/// inventories; a compiler moving a large directory does not walk its tree.
pub struct RuntimeOverlay<'a> {
    baseline: ManifestNamespace<'a>,
    changes: Vec<Change>,
    next_allocation: usize,
    private_mounts:
        Option<std::borrow::Cow<'a, std::collections::BTreeMap<BuildPath, crate::TreeManifest>>>,
    #[cfg(target_os = "linux")]
    descriptors: BTreeMap<u64, RuntimeNode>,
    #[cfg(target_os = "linux")]
    kernel_entries: std::collections::BTreeMap<BuildPath, PathKind>,
}

impl<'a> RuntimeOverlay<'a> {
    #[must_use = "overlay must be used for runtime path resolution"]
    pub fn new(baseline: &ManifestNamespace<'a>) -> Self {
        Self::from_namespace(baseline.clone())
    }

    const fn from_namespace(baseline: ManifestNamespace<'a>) -> Self {
        Self {
            baseline,
            changes: Vec::new(),
            next_allocation: 0,
            private_mounts: None,
            #[cfg(target_os = "linux")]
            descriptors: BTreeMap::new(),
            #[cfg(target_os = "linux")]
            kernel_entries: std::collections::BTreeMap::new(),
        }
    }

    #[cfg(all(
        target_os = "linux",
        feature = "mapping",
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn kernel_entries(
        &mut self,
        entries: &std::collections::BTreeMap<BuildPath, PathKind>,
    ) {
        self.kernel_entries.clone_from(entries);
    }

    #[cfg(all(
        target_os = "linux",
        feature = "mapping",
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn mount_private_cow(
        &mut self,
        mounts: std::borrow::Cow<'a, BTreeMap<BuildPath, crate::TreeManifest>>,
    ) -> Result<()> {
        for path in mounts.keys() {
            ensure!(
                self.baseline.object_at(path)?.is_none(),
                "private runtime mount hides an admitted input"
            );
            ensure!(
                self.baseline
                    .object_at(&super::namespace::parent(path)?)?
                    .is_some_and(ManifestObject::is_directory),
                "missing private runtime mount parent"
            );
        }
        self.private_mounts = Some(mounts);
        Ok(())
    }

    #[cfg(all(
        feature = "normalized-discovery",
        feature = "mapping",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn owned(
        namespace: ManifestNamespace<'static>,
        mounts: BTreeMap<BuildPath, crate::TreeManifest>,
    ) -> Result<RuntimeOverlay<'static>> {
        let mut overlay = RuntimeOverlay::from_namespace(namespace);
        overlay.mount_private_cow(std::borrow::Cow::Owned(mounts))?;
        Ok(overlay)
    }

    #[cfg(all(
        feature = "normalized-discovery",
        feature = "mapping",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn extend_root(&mut self, next: &crate::TreeManifest) -> Result<()> {
        self.baseline.extend_root(next)
    }

    /// Compiler-visible identity of an ordinary admitted or generated
    /// inode. The mount point used for a particular lookup is deliberately
    /// separate from its backing group: a writable binding can preserve a
    /// hardlink group shared with its read-only backing view.
    #[cfg(all(
        target_os = "linux",
        feature = "mapping",
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn logical_identity(&self, node: &RuntimeNode) -> Result<Option<LogicalIdentity>> {
        let (birth, generation) = match &node.inode {
            Inode::Immutable(path) => (Some(path), None),
            Inode::Generated { birth, generation } => (birth.as_ref(), Some(*generation)),
            Inode::KernelDescriptor(_) | Inode::DescriptorAlias { .. } => return Ok(None),
        };
        if birth.is_some_and(super::kernel::mounted) {
            // Kernel-owned proc/dev objects have a separate contract.
            return Ok(None);
        }
        let group = birth.map(|path| self.backing_group(path));
        let mut identity = logical_identity(group, birth, generation)?;
        identity.directory = node.kind.is_directory();
        Ok(Some(identity))
    }

    /// The logical filesystem owning a coordinate, independent of bind
    /// boundaries inside the same admitted backing tree.
    #[cfg(all(
        target_os = "linux",
        feature = "mapping",
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn backing_group(&self, path: &BuildPath) -> &[u8] {
        self.private_mounts
            .as_deref()
            .and_then(|mounts| mounts.keys().find(|point| path.within(point.as_bytes())))
            .map_or_else(|| self.baseline.filesystem_root(path), BuildPath::as_bytes)
    }

    /// A directory stream enumerates the filesystem under the opened
    /// directory, not the namespace obtained by following every child.
    /// In particular a covered mountpoint has its own backing inode and
    /// ".." in the root of an independently mounted filesystem is itself.
    #[cfg(all(
        target_os = "linux",
        feature = "mapping",
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn directory_inode(
        &self,
        directory: &BuildPath,
        node: &RuntimeNode,
        name: &[u8],
    ) -> Result<Option<u64>> {
        let group = self.backing_group(directory);
        if name == b"." || (name == b".." && directory.as_bytes() == group) {
            return Ok(self.logical_identity(node)?.map(|identity| identity.inode));
        }
        let target = if name == b".." {
            super::namespace::parent(directory)?
        } else {
            super::namespace::child(directory, name)?
        };
        if self.backing_group(&target) != group || super::kernel::mounted(&target) {
            // The child name is a mountpoint in this directory's backing
            // tree. Its covered inode must not alias the mounted root.
            return Ok(Some(
                logical_identity(Some(group), Some(&target), None)?.inode,
            ));
        }
        let PathState::Present(node) = self.entry(&target)? else {
            anyhow::bail!("directory entry has no admitted inode: {target:?}");
        };
        Ok(self.logical_identity(&node)?.map(|identity| identity.inode))
    }

    /// Inspect a canonical name after all preceding runtime mutations.
    /// # Errors
    /// Invalid baseline topology or a malformed rebased path.
    pub fn entry(&self, path: &BuildPath) -> Result<PathState> {
        let mut path = path.clone();
        for change in self.changes.iter().rev() {
            match change {
                Change::Create {
                    path: created,
                    node,
                } if path.within(created.as_bytes()) => {
                    return Ok(if path == *created {
                        PathState::Present(node.clone())
                    } else {
                        PathState::PrivateAbsent
                    });
                }
                Change::Remove(removed) if path.within(removed.as_bytes()) => {
                    return Ok(PathState::PrivateAbsent);
                }
                Change::Rename {
                    source,
                    destination,
                    exchange,
                } => {
                    if path.within(destination.as_bytes()) {
                        path = rebase(&path, destination, source)?;
                    } else if path.within(source.as_bytes()) {
                        if *exchange {
                            path = rebase(&path, source, destination)?;
                        } else {
                            return Ok(PathState::PrivateAbsent);
                        }
                    }
                }
                _ => {}
            }
        }
        #[cfg(target_os = "linux")]
        if super::kernel::mounted(&path) {
            let kind = super::kernel::fixed_entry(&path)
                .or_else(|| self.kernel_entries.get(&path).cloned());
            let Some(kind) = kind else {
                return Ok(PathState::PrivateAbsent);
            };
            let inode = if let PathKind::DescriptorLink { opened, .. } = &kind {
                Inode::DescriptorAlias {
                    path,
                    referent: Box::new(
                        self.descriptors
                            .get(opened)
                            .context("descriptor link refers to an unobserved open")?
                            .clone(),
                    ),
                }
            } else {
                Inode::Immutable(path)
            };
            return Ok(PathState::Present(RuntimeNode {
                origin: None,
                inode,
                kind,
                descriptor_spelling: None,
            }));
        }
        if let Some((point, tree)) = self.private_mounts.as_deref().and_then(|mounts| {
            mounts
                .iter()
                .find(|(point, _)| path.within(point.as_bytes()))
        }) {
            return match ManifestNamespace::object_identity_in_tree(
                tree,
                &path,
                point.as_bytes().len(),
            )? {
                Some((object, inode)) => Ok(PathState::Present(RuntimeNode {
                    origin: None,
                    kind: PathKind::from_manifest(object)?,
                    inode: Inode::Immutable(inode),
                    descriptor_spelling: None,
                })),
                None => Ok(PathState::PrivateAbsent),
            };
        }
        match self.baseline.object_identity_at(&path)? {
            Some((object, inode)) => Ok(PathState::Present(RuntimeNode {
                origin: Some(path),
                kind: PathKind::from_manifest(object)?,
                inode: Inode::Immutable(inode),
                descriptor_spelling: None,
            })),
            None => Ok(PathState::CallerAbsent(path)),
        }
    }

    /// The revision changes whenever execution changes namespace topology.
    #[must_use = "directory stream validation requires a stable overlay revision"]
    pub const fn revision(&self) -> usize {
        self.changes.len()
    }

    /// Immediate current directory names, including generated and moved
    /// entries. Walk the mutation log backwards, rebasing only this
    /// directory and collecting affected direct children, never subtrees.
    ///
    /// # Errors
    /// Invalid namespace or directory mutation topology.
    pub fn children(&self, directory: &BuildPath) -> Result<BTreeSet<Vec<u8>>> {
        let mut current = directory.clone();
        let mut names = BTreeSet::new();
        let mut baseline = true;
        for change in self.changes.iter().rev() {
            match change {
                Change::Create { path, .. } | Change::Remove(path) => {
                    immediate_name(&current, path, &mut names)?;
                    if current.within(path.as_bytes()) {
                        baseline = false;
                        break;
                    }
                }
                Change::Rename {
                    source,
                    destination,
                    exchange,
                } => {
                    immediate_name(&current, source, &mut names)?;
                    immediate_name(&current, destination, &mut names)?;
                    if current.within(destination.as_bytes()) {
                        current = rebase(&current, destination, source)?;
                    } else if current.within(source.as_bytes()) {
                        if *exchange {
                            current = rebase(&current, source, destination)?;
                        } else {
                            baseline = false;
                            break;
                        }
                    }
                }
            }
        }
        if baseline {
            names.extend(self.initial_children(&current)?);
        }
        let mut present = BTreeSet::new();
        for name in names {
            if matches!(
                self.entry(&child(directory, &name)?)?,
                PathState::Present(_)
            ) {
                present.insert(name);
            }
        }
        Ok(present)
    }

    fn initial_children(&self, directory: &BuildPath) -> Result<BTreeSet<Vec<u8>>> {
        if let Some((point, tree)) = self.private_mounts.as_deref().and_then(|mounts| {
            mounts
                .iter()
                .find(|(point, _)| directory.within(point.as_bytes()))
        }) {
            let suffix = &directory.as_bytes()[point.as_bytes().len()..];
            let local = BuildPath::new(if suffix.is_empty() {
                b"/".to_vec()
            } else {
                suffix.to_vec()
            })?;
            let namespace = ManifestNamespace::new(tree, BTreeMap::new())?;
            return Ok(namespace
                .children(&local)?
                .into_iter()
                .map(|(name, _)| name)
                .collect());
        }
        let mut names: BTreeSet<_> = self
            .baseline
            .children(directory)?
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        if let Some(mounts) = self.private_mounts.as_deref() {
            for point in mounts.keys() {
                immediate_name(directory, point, &mut names)?;
            }
        }
        Ok(names)
    }

    /// Resolve an observed path through the current overlay, with the same
    /// component traversal as the immutable baseline.
    /// # Errors
    /// Invalid topology or lookup semantics.
    pub fn resolve(
        &self,
        path: &ObservedPath,
        policy: ResolutionPolicy<'_>,
    ) -> Result<NamespaceLookup<RuntimeNode>> {
        resolve_path(path, policy, |path| {
            Ok(match self.entry(path)? {
                PathState::Present(node) => Some(node),
                PathState::CallerAbsent(_) | PathState::PrivateAbsent => None,
            })
        })
    }

    // Allocate only on successful creation, not on opens, descriptor
    // duplication, renames or hardlinks. An anonymous inode gets the same
    // generation discipline as a named inode, without using fd numbers.
    const fn allocate(&mut self, birth: Option<BuildPath>, kind: PathKind) -> RuntimeNode {
        let generation = self.next_allocation;
        self.next_allocation += 1;
        RuntimeNode {
            origin: None,
            kind,
            inode: Inode::Generated { birth, generation },
            descriptor_spelling: None,
        }
    }

    /// Install a new execution-created inode at its actual canonical name.
    pub fn create(&mut self, path: BuildPath, kind: PathKind) {
        let node = self.allocate(Some(path.clone()), kind);
        self.changes.push(Change::Create { path, node });
    }

    #[cfg(all(
        target_os = "linux",
        feature = "mapping",
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) const fn unnamed_file(&mut self, birth: Option<BuildPath>) -> RuntimeNode {
        self.allocate(birth, PathKind::File)
    }

    #[cfg(all(
        target_os = "linux",
        feature = "mapping",
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn descriptor(&self, opened: u64) -> Result<&RuntimeNode> {
        self.descriptors
            .get(&opened)
            .context("unknown observed inode identity")
    }

    #[cfg(all(
        target_os = "linux",
        feature = "mapping",
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn remember_descriptor(&mut self, opened: u64, mut node: RuntimeNode) -> Result<()> {
        ensure!(
            node.kind == PathKind::File || node.kind.symlink_target().is_some(),
            "open descriptor does not refer to a regular inode or symlink"
        );
        node.descriptor_spelling = None;
        ensure!(
            self.descriptors.insert(opened, node).is_none(),
            "duplicate observed open identity"
        );
        Ok(())
    }

    /// A successful unlink or rmdir makes this name private absence.
    pub fn remove(&mut self, path: BuildPath) {
        self.changes.push(Change::Remove(path));
    }

    /// A successful hardlink retains the source inode's type and identity.
    /// # Errors
    /// The source name cannot be resolved.
    pub fn link(&mut self, source: &BuildPath, destination: BuildPath) -> Result<()> {
        let PathState::Present(node) = self.entry(source)? else {
            anyhow::bail!("successful runtime hardlink has no source inode");
        };
        self.link_node(node, destination);
        Ok(())
    }

    pub(super) fn link_node(&mut self, mut node: RuntimeNode, destination: BuildPath) {
        node.descriptor_spelling = None;
        self.changes.push(Change::Create {
            path: destination,
            node,
        });
    }

    /// Move or exchange names (including entire subtrees). A successful
    /// rename between two names of the same inode is a kernel no-op.
    /// # Errors
    /// Missing source, or invalid exchange or directory topology.
    pub fn rename(
        &mut self,
        source: BuildPath,
        destination: BuildPath,
        exchange: bool,
    ) -> Result<()> {
        let PathState::Present(source_node) = self.entry(&source)? else {
            anyhow::bail!("successful runtime rename has no source inode");
        };
        let target = self.entry(&destination)?;
        if let PathState::Present(target) = &target
            && source_node.same_inode(target)
        {
            return Ok(());
        }
        ensure!(
            !exchange || matches!(target, PathState::Present(_)),
            "successful runtime exchange has no destination inode"
        );
        ensure!(
            !source.within(destination.as_bytes()) && !destination.within(source.as_bytes()),
            "overlapping runtime rename"
        );
        self.changes.push(Change::Rename {
            source,
            destination,
            exchange,
        });
        Ok(())
    }
}

fn immediate_name(
    directory: &BuildPath,
    path: &BuildPath,
    names: &mut BTreeSet<Vec<u8>>,
) -> Result<()> {
    if path != directory && parent(path)? == *directory {
        let name = path
            .as_bytes()
            .rsplit(|byte| *byte == b'/')
            .next()
            .context("missing child name")?;
        names.insert(name.to_vec());
    }
    Ok(())
}

fn rebase(path: &BuildPath, from: &BuildPath, to: &BuildPath) -> Result<BuildPath> {
    let suffix = path
        .as_bytes()
        .strip_prefix(from.as_bytes())
        .context("invalid rename source")?;
    BuildPath::new([to.as_bytes(), suffix].concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlobRef, ContentId, TreeManifest, TreeMetadata, TreePath};

    fn path(bytes: &[u8]) -> Result<BuildPath> {
        BuildPath::new(bytes.to_vec())
    }

    fn fixture() -> Result<TreeManifest> {
        let directory = TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY);
        let file = TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(b"payload"),
                size: 7,
            },
            metadata: TreeMetadata::compiler_file(0o644),
        };
        let manifest = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: [
                (b"caller".as_slice(), directory.clone()),
                (b"caller/file", file.clone()),
                (
                    b"caller/linked",
                    TreeEntry::Hardlink(TreePath::new(b"caller/file".to_vec())?),
                ),
                (b"other", directory),
                (b"other/other-file", file),
            ]
            .into_iter()
            .map(|(name, entry)| Ok((TreePath::new(name.to_vec())?, entry)))
            .collect::<Result<_>>()?,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    #[test]
    fn moved_caller_directory_keeps_unseen_children_in_its_original_namespace() -> Result<()> {
        let manifest = fixture()?;
        let baseline = ManifestNamespace::new(&manifest, std::collections::BTreeMap::new())?;
        let mut overlay = RuntimeOverlay::new(&baseline);
        overlay.rename(path(b"/caller")?, path(b"/moved")?, false)?;
        assert_eq!(
            overlay.entry(&path(b"/caller/never-staged")?)?,
            PathState::PrivateAbsent
        );
        assert_eq!(
            overlay.entry(&path(b"/moved/never-staged")?)?,
            PathState::CallerAbsent(path(b"/caller/never-staged")?)
        );
        overlay.rename(path(b"/moved")?, path(b"/other")?, true)?;
        assert_eq!(
            overlay.entry(&path(b"/other/never-staged")?)?,
            PathState::CallerAbsent(path(b"/caller/never-staged")?)
        );
        assert_eq!(
            overlay.entry(&path(b"/moved/never-staged")?)?,
            PathState::CallerAbsent(path(b"/other/never-staged")?)
        );
        overlay.remove(path(b"/other/file")?);
        assert_eq!(
            overlay.entry(&path(b"/other/file")?)?,
            PathState::PrivateAbsent
        );
        overlay.create(path(b"/caller")?, PathKind::Directory);
        assert_eq!(
            overlay.entry(&path(b"/caller/never-staged")?)?,
            PathState::PrivateAbsent
        );
        Ok(())
    }

    #[test]
    fn generated_links_and_renames_keep_topology_and_hardlink_identity() -> Result<()> {
        let manifest = fixture()?;
        let baseline = ManifestNamespace::new(&manifest, std::collections::BTreeMap::new())?;
        let mut overlay = RuntimeOverlay::new(&baseline);
        overlay.rename(path(b"/caller/file")?, path(b"/caller/linked")?, false)?;
        assert!(matches!(
            overlay.entry(&path(b"/caller/file")?)?,
            PathState::Present(_)
        ));
        overlay.create(path(b"/scratch")?, PathKind::Directory);
        overlay.create(
            path(b"/scratch/link")?,
            PathKind::Symlink(b"../caller".to_vec()),
        );
        let operand = ObservedPath::new(b"/scratch/link/never-staged".to_vec())?;
        let result = overlay.resolve(&operand, ResolutionPolicy::ordinary(true))?;
        let NamespaceLookup::Failed { path: missing, .. } = result else {
            anyhow::bail!("expected missing child through generated symlink");
        };
        assert_eq!(
            overlay.entry(&missing)?,
            PathState::CallerAbsent(path(b"/caller/never-staged")?)
        );
        overlay.create(path(b"/scratch/file")?, PathKind::File);
        overlay.link(&path(b"/scratch/file")?, path(b"/scratch/alias")?)?;
        overlay.rename(path(b"/scratch/file")?, path(b"/scratch/alias")?, false)?;
        assert!(matches!(
            overlay.entry(&path(b"/scratch/file")?)?,
            PathState::Present(_)
        ));
        overlay.remove(path(b"/scratch/file")?);
        assert!(matches!(
            overlay.entry(&path(b"/scratch/alias")?)?,
            PathState::Present(RuntimeNode {
                origin: None,
                kind: PathKind::File,
                ..
            })
        ));
        Ok(())
    }
    #[test]
    fn current_directory_membership_follows_moves_and_generated_children() -> Result<()> {
        let manifest = fixture()?;
        let baseline = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let mut overlay = RuntimeOverlay::new(&baseline);
        overlay.create(path(b"/caller/generated")?, PathKind::File);
        overlay.remove(path(b"/caller/file")?);
        overlay.rename(path(b"/caller")?, path(b"/moved")?, false)?;
        overlay.create(path(b"/moved/after")?, PathKind::File);
        assert_eq!(
            overlay.children(&path(b"/moved")?)?,
            BTreeSet::from([b"linked".to_vec(), b"generated".to_vec(), b"after".to_vec()])
        );
        overlay.rename(path(b"/moved")?, path(b"/other")?, true)?;
        assert_eq!(
            overlay.children(&path(b"/other")?)?,
            BTreeSet::from([b"linked".to_vec(), b"generated".to_vec(), b"after".to_vec()])
        );
        assert_eq!(
            overlay.children(&path(b"/moved")?)?,
            BTreeSet::from([b"other-file".to_vec()])
        );
        overlay.create(path(b"/caller")?, PathKind::Directory);
        overlay.create(path(b"/caller/new")?, PathKind::Directory);
        assert_eq!(
            overlay.children(&path(b"/caller")?)?,
            BTreeSet::from([b"new".to_vec()])
        );
        Ok(())
    }
}
