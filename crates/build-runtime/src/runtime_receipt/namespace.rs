//! Resolve names in the exact admitted immutable execution namespace.
//!
//! Do not canonicalize an observed operand lexically before following
//! links: link/.., trailing slashes, and intermediate non-directories
//! all change the kernel's lookup outcome.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, VecDeque},
    ops::Bound::{Excluded, Included, Unbounded},
};

use anyhow::{Context, Result, ensure};

use super::ObservedPath;
use crate::{BuildPath, ExecutionSpec, TreeEntry, TreeManifest, TreeMetadata, TreePath};

/// The admitted immutable object reached by a lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestObject<'a> {
    Directory(TreeMetadata),
    Entry(&'a TreeEntry),
}

impl<'a> ManifestObject<'a> {
    #[must_use = "directory traversal depends on the resolved object type"]
    pub const fn is_directory(self) -> bool {
        matches!(
            self,
            Self::Directory(_) | Self::Entry(TreeEntry::Directory(_))
        )
    }

    #[must_use = "symlink traversal depends on the literal target"]
    pub fn symlink(self) -> Option<&'a [u8]> {
        match self {
            Self::Entry(TreeEntry::Symlink { target, .. }) => Some(target),
            _ => None,
        }
    }
}

/// Path-resolution failures are not interchangeable. In particular a
/// missing component may be provided by the caller, while an existing
/// regular file in a prefix prevents traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupFailure {
    Absent,
    NotDirectory,
    SymlinkLoop,
    NameTooLong,
    BoundaryEscape,
}

/// The topology needed for kernel pathname traversal. Implementations may
/// borrow immutable entries or own the nodes of a changing namespace.
pub trait NamespaceEntry {
    fn is_directory(&self) -> bool;
    fn symlink_target(&self) -> Option<&[u8]>;
    fn is_magic_link(&self) -> bool {
        false
    }
    /// A kernel magic link can refer directly to an inode with no pathname.
    fn direct_target(&self) -> Option<Self>
    where
        Self: Sized,
    {
        None
    }
}

impl NamespaceEntry for ManifestObject<'_> {
    fn is_directory(&self) -> bool {
        (*self).is_directory()
    }

    fn symlink_target(&self) -> Option<&[u8]> {
        self.symlink()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum NamespaceLookup<T> {
    Present {
        path: BuildPath,
        object: T,
    },
    Failed {
        path: BuildPath,
        reason: LookupFailure,
        /// True only when the failed component was the final name of
        /// the fully traversed operand, with no trailing slash.
        final_component: bool,
    },
}

pub type ManifestLookup<'a> = NamespaceLookup<ManifestObject<'a>>;

/// A directory descriptor used as a temporary root or traversal boundary.
#[derive(Clone, Copy)]
pub enum Boundary<'a> {
    Rooted(&'a BuildPath),
    Beneath(&'a BuildPath),
    /// An absolute operand is prohibited by BENEATH before traversal.
    BeneathAbsolute(&'a BuildPath),
}

#[derive(Clone, Copy)]
pub struct ResolutionPolicy<'a> {
    pub follow_final: bool,
    pub boundary: Option<Boundary<'a>>,
    /// The kernel begins relative lookup at this already-open directory,
    /// without traversing its ancestors from the namespace root.
    pub start: Option<&'a BuildPath>,
    /// Exact mount points when crossing mounts is forbidden.
    pub mount_points: Option<&'a BTreeSet<BuildPath>>,
    pub no_symlinks: bool,
    pub no_magic_links: bool,
}

impl ResolutionPolicy<'_> {
    #[must_use = "lookup semantics are part of the observed operation"]
    pub const fn ordinary(follow_final: bool) -> Self {
        Self {
            follow_final,
            boundary: None,
            start: None,
            mount_points: None,
            no_symlinks: false,
            no_magic_links: false,
        }
    }
}

/// A composed root and non-overlapping explicit mounts.
///
/// Manifests must already be verified. Generated writable entries and
/// sandbox pseudo-filesystems are separate from this immutable baseline.
#[derive(Clone)]
pub struct ManifestNamespace<'a> {
    root: Cow<'a, TreeManifest>,
    root_files: BTreeMap<TreePath, TreeEntry>,
    mounts: BTreeMap<BuildPath, Cow<'a, TreeManifest>>,
    mount_points: BTreeSet<BuildPath>,
}

impl<'a> ManifestNamespace<'a> {
    /// Use the same mount topology as the execution specification.
    ///
    /// # Errors
    /// Invalid mount point or overlapping mounts.
    pub fn new(
        root: &'a TreeManifest,
        mounts: BTreeMap<BuildPath, &'a TreeManifest>,
    ) -> Result<Self> {
        for point in mounts.keys() {
            ensure!(
                point.as_bytes() != b"/",
                "explicit mount replaces execution root"
            );
            ensure!(
                !mounts
                    .keys()
                    .any(|other| other != point && point.within(other.as_bytes())),
                "overlapping execution mounts"
            );
            ensure!(
                matches!(
                    root.entries.get(&point.as_bytes()[1..]),
                    Some(TreeEntry::Directory(_))
                ),
                "mount point is not an immutable directory"
            );
        }
        let mut mount_points = mounts.keys().cloned().collect::<BTreeSet<_>>();
        // Bubblewrap creates new proc/dev mounts after binding the CAS root.
        // Each supplied character device is itself a bind mount.
        for point in [
            b"/proc".as_slice(),
            b"/dev",
            b"/dev/pts",
            b"/dev/null",
            b"/dev/zero",
            b"/dev/full",
            b"/dev/random",
            b"/dev/urandom",
            b"/dev/tty",
            b"/tmp",
        ] {
            mount_points.insert(BuildPath::new(point.to_vec())?);
        }
        Ok(Self {
            root: Cow::Borrowed(root),
            root_files: BTreeMap::new(),
            mounts: mounts
                .into_iter()
                .map(|(path, tree)| (path, Cow::Borrowed(tree)))
                .collect(),
            mount_points,
        })
    }

    /// Use a verified prepared root and an independently generated flat
    /// overlay. Response files do not become caller inputs or change root
    /// identity, but their names and bytes participate in physical lookups.
    ///
    /// # Errors
    /// Invalid mount point, conflicting overlay or inconsistent content length.
    #[cfg(all(target_os = "linux", feature = "mapping"))]
    pub fn new_prepared(
        root: &'a crate::PreparedNamespace,
        mounts: BTreeMap<BuildPath, &'a TreeManifest>,
        root_files: Option<TreeManifest>,
    ) -> Result<Self> {
        let mut namespace = Self::new(root.manifest(), mounts)?;
        if let Some(files) = root_files {
            root.validate_root_files(&files)?;
            namespace.root_files = files.entries;
        }
        Ok(namespace)
    }

    /// Compute the worker's writable bind destinations, from exactly the
    /// same admitted manifests used for replay. Nested bindings are redundant
    /// only when both paths belong to the same immutable backing tree.
    ///
    /// # Errors
    /// A declared scratch or output has an invalid immutable destination.
    pub fn writable_locations(&self, spec: &ExecutionSpec) -> Result<BTreeSet<BuildPath>> {
        let mut writable = BTreeSet::from([BuildPath::new(b"/tmp".to_vec())?]);
        let require_directory = |path: &BuildPath| -> Result<()> {
            ensure!(
                self.object_at(path)?
                    .is_some_and(ManifestObject::is_directory),
                "native directory is not declared: {path:?}"
            );
            Ok(())
        };
        for path in &spec.scratch {
            require_directory(path)?;
            writable.insert(path.clone());
        }
        // Establish generated-directory bindings before their named children.
        // A child parent may be created by the compiler during this action.
        for output in spec
            .outputs
            .values()
            .filter(|output| output.kind.is_tree())
            .chain(
                spec.outputs
                    .values()
                    .filter(|output| !output.kind.is_tree()),
            )
        {
            if output.kind.is_tree() && self.object_at(&output.path)?.is_some() {
                require_directory(&output.path)?;
                writable.insert(output.path.clone());
                continue;
            }
            let (tree, offset) = self.location(&output.path);
            let suffix = &output.path.as_bytes()[offset..];
            ensure!(
                !suffix.is_empty() && suffix != b"/",
                "file output cannot replace a mount root"
            );
            let overlay = (offset == 0)
                .then(|| self.root_files.get(&suffix[1..]))
                .flatten();
            if let Some(entry) = overlay.or_else(|| tree.entries.get(&suffix[1..])) {
                ensure!(
                    spec.compiler_result.is_none()
                        && output.kind.is_regular_file()
                        && matches!(entry, TreeEntry::File { .. }),
                    "existing file output is not a regular replacement input"
                );
            }
            let parent = parent(&output.path)?;
            let object = self.object_at(&parent)?;
            if object.is_some_and(ManifestObject::is_directory) {
                writable.insert(parent);
                continue;
            }
            if output.kind == crate::OutputKind::FileWithParents && object.is_none() {
                let mount = self.location(&parent).1;
                let ancestor = self.generated_file_ancestor(&parent, mount)?;
                writable.insert(ancestor);
                continue;
            }
            // A generated tree's writable backing also covers descendants
            // created during execution, but not a different input mount.
            let mount = self.location(&parent).1;
            ensure!(
                object.is_none()
                    && !output.kind.is_tree()
                    && spec
                        .outputs
                        .values()
                        .any(|tree| tree.generated_file_child(output).is_some())
                    && writable.iter().any(|point| {
                        parent.within(point.as_bytes()) && point.as_bytes().len() >= mount
                    }),
                "native directory is not declared: {parent:?}"
            );
        }
        let mut result = BTreeSet::new();
        for path in writable {
            let mount = self.location(&path).1;
            if !result.iter().any(|point: &BuildPath| {
                path.within(point.as_bytes()) && point.as_bytes().len() >= mount
            }) {
                result.insert(path);
            }
        }
        Ok(result)
    }

    fn generated_file_ancestor(&self, path: &BuildPath, mount: usize) -> Result<BuildPath> {
        let mut ancestor = path.clone();
        loop {
            ensure!(
                self.location(&ancestor).1 == mount,
                "generated output parent crosses an input mount"
            );
            if let Some(object) = self.object_at(&ancestor)? {
                ensure!(
                    object.is_directory(),
                    "generated output parent is not a directory"
                );
                ensure!(
                    ancestor.as_bytes() != b"/",
                    "generated output cannot make the root writable"
                );
                return Ok(ancestor);
            }
            ancestor = parent(&ancestor)?;
        }
    }

    /// Include private writable and incremental mounts in replay geometry.
    ///
    /// # Errors
    /// The execution declaration cannot be mounted.
    pub fn with_execution_layout(mut self, spec: &ExecutionSpec) -> Result<Self> {
        let writable = self.writable_locations(spec)?;
        self.mount_points.extend(writable);
        if spec.rust_incremental_family()?.is_some() {
            self.mount_points.insert(BuildPath::new(
                crate::RUST_INCREMENTAL_DIRECTORY.as_bytes().to_vec(),
            )?);
        }
        Ok(self)
    }

    #[cfg(all(
        feature = "normalized-discovery",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn with_runtime_mounts(
        mut self,
        mounts: impl IntoIterator<Item = BuildPath>,
    ) -> Self {
        self.mount_points.extend(mounts);
        self
    }

    /// Identify the mount boundaries available to mount-sensitive lookups.
    /// This deliberately excludes host mount IDs and backing paths.
    ///
    /// # Errors
    /// The mount geometry cannot be serialized.
    pub fn mount_layout_identity(&self) -> Result<crate::ContentId> {
        Ok(crate::ContentId(crate::identity::typed_digest(
            b"native-runtime-mount-layout-v1\0",
            &self.mount_points,
        )?))
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    pub(super) const fn mount_points(&self) -> &BTreeSet<BuildPath> {
        &self.mount_points
    }

    #[cfg(all(
        feature = "normalized-discovery",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn into_owned(self) -> ManifestNamespace<'static> {
        ManifestNamespace {
            root: Cow::Owned(self.root.into_owned()),
            root_files: self.root_files,
            mounts: self
                .mounts
                .into_iter()
                .map(|(path, tree)| (path, Cow::Owned(tree.into_owned())))
                .collect(),
            mount_points: self.mount_points,
        }
    }

    /// The late-input installer has already verified the append-only root.
    /// Keep synthetic initial entries (such as lowered response files).
    #[cfg(all(
        feature = "normalized-discovery",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn extend_root(&mut self, next: &TreeManifest) -> Result<()> {
        let root = self.root.to_mut();
        ensure!(root.root == next.root, "late root metadata changed");
        for (path, entry) in &next.entries {
            ensure!(
                !self.root_files.contains_key(path),
                "late root shadows generated file"
            );
            if let Some(previous) = root.entries.get(path) {
                ensure!(
                    previous == entry,
                    "late root replaces logical input {path:?}"
                );
            } else {
                root.entries.insert(path.clone(), entry.clone());
            }
        }
        Ok(())
    }

    /// Logical backing tree of a coordinate, independent of additional
    /// writable bindings of that tree.
    #[cfg(all(
        target_os = "linux",
        feature = "mapping",
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn filesystem_root(&self, path: &BuildPath) -> &[u8] {
        self.mounts
            .keys()
            .find(|point| path.within(point.as_bytes()))
            .map_or(b"/", BuildPath::as_bytes)
    }

    fn location(&self, path: &BuildPath) -> (&TreeManifest, usize) {
        self.mounts
            .iter()
            .find(|(point, _)| path.within(point.as_bytes()))
            .map_or_else(
                || (self.root.as_ref(), 0),
                |(point, tree)| (tree.as_ref(), point.as_bytes().len()),
            )
    }

    pub(super) fn object_at(&self, path: &BuildPath) -> Result<Option<ManifestObject<'_>>> {
        Ok(self.object_identity_at(path)?.map(|(object, _)| object))
    }

    pub(super) fn object_identity_at(
        &self,
        path: &BuildPath,
    ) -> Result<Option<(ManifestObject<'_>, BuildPath)>> {
        let (tree, offset) = self.location(path);
        if offset == 0
            && let Some(entry) = self.root_files.get(&path.as_bytes()[1..])
        {
            return Ok(Some((ManifestObject::Entry(entry), path.clone())));
        }
        Self::object_identity_in_tree(tree, path, offset)
    }

    pub(super) fn object_identity_in_tree<'b>(
        tree: &'b TreeManifest,
        path: &BuildPath,
        offset: usize,
    ) -> Result<Option<(ManifestObject<'b>, BuildPath)>> {
        let suffix = &path.as_bytes()[offset..];
        if suffix.is_empty() || suffix == b"/" {
            return Ok(Some((ManifestObject::Directory(tree.root), path.clone())));
        }
        let Some(entry) = tree.entries.get(&suffix[1..]) else {
            return Ok(None);
        };
        let (entry, identity) = if let TreeEntry::Hardlink(target) = entry {
            let identity =
                BuildPath::new([&path.as_bytes()[..offset], b"/", target.as_bytes()].concat())?;
            let target = tree
                .entries
                .get(target)
                .context("missing hardlink target")?;
            ensure!(
                matches!(target, TreeEntry::File { .. } | TreeEntry::Symlink { .. }),
                "invalid hardlink target"
            );
            (target, identity)
        } else {
            (entry, path.clone())
        };
        Ok(Some((ManifestObject::Entry(entry), identity)))
    }

    /// Resolve a byte-spelled operand with Linux component traversal.
    ///
    /// Follow intermediate symlinks even for a no-follow final lookup.
    /// Return the first failing component and its reason rather than
    /// guessing a canonical path for a lookup that did not succeed.
    ///
    /// # Errors
    /// An admitted manifest violates its tree contract.
    pub fn resolve(&self, path: &ObservedPath, follow_final: bool) -> Result<ManifestLookup<'_>> {
        resolve_path(path, ResolutionPolicy::ordinary(follow_final), |path| {
            self.object_at(path)
        })
    }

    /// Test every canonical component visited by an operand, including
    /// symlink targets, intermediate directories and the first missing
    /// component. A predicate can identify mutable namespace segments even
    /// when the final resolution lands outside them.
    ///
    /// # Errors
    /// An admitted manifest violates its tree contract.
    pub fn traverses_matching(
        &self,
        path: &ObservedPath,
        mut predicate: impl FnMut(&BuildPath) -> bool,
    ) -> Result<bool> {
        let mut matched = false;
        resolve_path(path, ResolutionPolicy::ordinary(true), |path| {
            matched |= predicate(path);
            self.object_at(path)
        })?;
        Ok(matched)
    }

    /// List only immediate immutable directory entries, not the subtree.
    ///
    /// The caller can compare the observed directory stream against these
    /// names and their types. Skip descendant ranges with ordered seeks.
    ///
    /// # Errors
    /// Path is absent, not a directory, or the tree is invalid.
    pub fn children(&self, directory: &BuildPath) -> Result<Vec<(Vec<u8>, ManifestObject<'_>)>> {
        ensure!(
            self.object_at(directory)?
                .is_some_and(ManifestObject::is_directory),
            "enumerated path is not a manifest directory"
        );
        let (tree, offset) = self.location(directory);
        let suffix = &directory.as_bytes()[offset..];
        let prefix = if suffix.is_empty() || suffix == b"/" {
            Vec::new()
        } else {
            [&suffix[1..], b"/"].concat()
        };
        let mut cursor = prefix.clone();
        let mut inclusive = true;
        let mut children = Vec::new();
        loop {
            let start = if inclusive {
                Included(cursor.as_slice())
            } else {
                Excluded(cursor.as_slice())
            };
            let Some((key, _)) = tree.entries.range::<[u8], _>((start, Unbounded)).next() else {
                break;
            };
            let Some(name) = key.as_bytes().strip_prefix(&prefix[..]) else {
                break;
            };
            if let Some(slash) = name.iter().position(|byte| *byte == b'/') {
                // All descendants of this child share child + '/'. Jump
                // past that range, but only after reaching a descendant:
                // direct children with names sorting before '/' must not
                // be skipped (for example "a" and "a\x01").
                cursor = [&prefix[..], &name[..slash], b"0"].concat();
                inclusive = true;
                continue;
            }
            let path = child(directory, name)?;
            let object = self.object_at(&path)?.context("missing manifest child")?;
            children.push((name.to_vec(), object));
            cursor = key.as_bytes().to_vec();
            inclusive = false;
        }
        if directory.as_bytes() == b"/" && !self.root_files.is_empty() {
            children.extend(
                self.root_files
                    .iter()
                    .map(|(path, entry)| (path.as_bytes().to_vec(), ManifestObject::Entry(entry))),
            );
            children.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        }
        Ok(children)
    }
}

const fn failed<T>(
    path: BuildPath,
    reason: LookupFailure,
    final_component: bool,
) -> NamespaceLookup<T> {
    NamespaceLookup::Failed {
        path,
        reason,
        final_component,
    }
}

/// Resolve an observed operand against a lazily supplied topology.
///
/// The callback receives only the canonical path of the next component, so
/// callers may discover new entries without lexical symlink normalization.
///
/// # Errors
/// A topology callback failed or a declared traversal root is unavailable.
pub fn resolve_path<T: NamespaceEntry>(
    path: &ObservedPath,
    policy: ResolutionPolicy<'_>,
    mut object_at: impl FnMut(&BuildPath) -> Result<Option<T>>,
) -> Result<NamespaceLookup<T>> {
    resolve_path_with_parent(path, policy, |path, _| object_at(path))
}

/// Resolve with notification of actual parent steps, including steps from
/// relative symlink targets. The callback receives the resolved predecessor,
/// rather than a lexically guessed prefix.
///
/// # Errors
/// A topology or parent-step callback failed.
pub fn resolve_path_with_parent<T: NamespaceEntry>(
    path: &ObservedPath,
    policy: ResolutionPolicy<'_>,
    mut object_at: impl FnMut(&BuildPath, Option<&BuildPath>) -> Result<Option<T>>,
) -> Result<NamespaceLookup<T>> {
    let root = BuildPath::new(b"/".to_vec())?;
    let (boundary, start, relative) = match traversal_scope(path, policy, &root) {
        Ok(scope) => scope,
        Err(at) => return Ok(failed(at.clone(), LookupFailure::BoundaryEscape, false)),
    };
    let mut pending = VecDeque::from_iter(relative.split(|byte| *byte == b'/').map(Cow::Borrowed));
    let mut current = start.clone();
    let mut object = object_at(&current, None)?.context("missing namespace traversal root")?;
    let mut followed = 0;
    while let Some(component) = pending.pop_front() {
        if !object.is_directory() {
            return Ok(failed(current, LookupFailure::NotDirectory, false));
        }
        match component.as_ref() {
            b"" | b"." => continue,
            b".." => {
                if current == *boundary {
                    if matches!(policy.boundary, Some(Boundary::Beneath(_))) {
                        return Ok(failed(current, LookupFailure::BoundaryEscape, false));
                    }
                    continue;
                }
                let previous = current;
                current = parent(&previous)?;
                if crosses_mount(policy, &previous, &current) {
                    return Ok(failed(current, LookupFailure::BoundaryEscape, false));
                }
                object =
                    object_at(&current, Some(&previous))?.context("missing namespace parent")?;
                continue;
            }
            _ => {}
        }
        let previous = current;
        current = child(&previous, &component)?;
        if component.len() > 255 {
            return Ok(failed(current, LookupFailure::NameTooLong, false));
        }
        let Some(found) = object_at(&current, None)? else {
            return Ok(failed(current, LookupFailure::Absent, pending.is_empty()));
        };
        if crosses_mount(policy, &previous, &current) {
            return Ok(failed(current, LookupFailure::BoundaryEscape, false));
        }
        if let Some(target) = found.symlink_target()
            && (policy.follow_final || !pending.is_empty())
        {
            followed += 1;
            if followed > 40
                || policy.no_symlinks
                || (policy.no_magic_links && found.is_magic_link())
            {
                return Ok(failed(current, LookupFailure::SymlinkLoop, false));
            }
            if policy.mount_points.is_some() && found.is_magic_link() {
                let target_path = BuildPath::new(target.to_vec()).ok();
                if target_path
                    .as_ref()
                    .is_none_or(|target| crosses_mount(policy, &current, target))
                {
                    return Ok(failed(current, LookupFailure::BoundaryEscape, false));
                }
                if let Some(referent) = found.direct_target() {
                    object = referent;
                } else {
                    current = target_path.context("missing kernel magic link target")?;
                    object =
                        object_at(&current, None)?.context("missing kernel magic link inode")?;
                }
                continue;
            }
            if let Some(referent) = found.direct_target() {
                object = referent;
                continue;
            }
            current = if target.starts_with(b"/") {
                if matches!(policy.boundary, Some(Boundary::Beneath(_))) {
                    return Ok(failed(current, LookupFailure::BoundaryEscape, false));
                }
                if crosses_mount(policy, &current, boundary) {
                    return Ok(failed(current, LookupFailure::BoundaryEscape, false));
                }
                boundary.clone()
            } else {
                parent(&current)?
            };
            object = object_at(&current, None)?.context("missing symlink parent")?;
            for component in target.split(|byte| *byte == b'/').rev() {
                pending.push_front(Cow::Owned(component.to_vec()));
            }
        } else {
            object = found;
        }
    }
    Ok(NamespaceLookup::Present {
        path: current,
        object,
    })
}

fn traversal_scope<'a>(
    path: &'a ObservedPath,
    policy: ResolutionPolicy<'a>,
    root: &'a BuildPath,
) -> std::result::Result<(&'a BuildPath, &'a BuildPath, &'a [u8]), &'a BuildPath> {
    let boundary = match policy.boundary {
        Some(Boundary::Rooted(path) | Boundary::Beneath(path)) => path,
        Some(Boundary::BeneathAbsolute(path)) => return Err(path),
        None => root,
    };
    let start = policy.start.unwrap_or(boundary);
    let relative = relative_to(path, start)
        .filter(|_| start.within(boundary.as_bytes()))
        .ok_or(start)?;
    Ok((boundary, start, relative))
}

fn relative_to<'a>(path: &'a ObservedPath, start: &BuildPath) -> Option<&'a [u8]> {
    let relative = path.as_bytes().strip_prefix(start.as_bytes())?;
    if start.as_bytes() != b"/" && !relative.is_empty() && !relative.starts_with(b"/") {
        return None;
    }
    Some(relative.strip_prefix(b"/").unwrap_or(relative))
}

fn crosses_mount(policy: ResolutionPolicy<'_>, from: &BuildPath, to: &BuildPath) -> bool {
    let Some(points) = policy.mount_points else {
        return false;
    };
    let mount = |path: &BuildPath| {
        points
            .iter()
            .filter(|point| path.within(point.as_bytes()))
            .max_by_key(|point| point.as_bytes().len())
    };
    mount(from) != mount(to)
}

pub(super) fn parent(path: &BuildPath) -> Result<BuildPath> {
    let bytes = path.as_bytes();
    let end = bytes
        .iter()
        .rposition(|byte| *byte == b'/')
        .unwrap_or(0)
        .max(1);
    BuildPath::new(bytes[..end].to_vec())
}

pub(super) fn child(path: &BuildPath, component: &[u8]) -> Result<BuildPath> {
    let mut bytes = path.as_bytes().to_vec();
    if bytes != b"/" {
        bytes.push(b'/');
    }
    bytes.extend_from_slice(component);
    BuildPath::new(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlobRef, ContentId, TreePath, TreeTimestamp};

    fn tree(entries: &[(&[u8], TreeEntry)]) -> Result<TreeManifest> {
        let entries = entries
            .iter()
            .map(|(name, entry)| Ok((TreePath::new(name.to_vec())?, entry.clone())))
            .collect::<Result<_>>()?;
        let tree = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries,
        };
        tree.validate()?;
        Ok(tree)
    }

    fn directory() -> TreeEntry {
        TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY)
    }

    fn file() -> TreeEntry {
        TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(b"payload"),
                size: 7,
            },
            metadata: TreeMetadata::compiler_file(0o644),
        }
    }

    fn link(target: &[u8]) -> TreeEntry {
        TreeEntry::Symlink {
            target: target.to_vec(),
            modified: TreeTimestamp::COMPILER,
        }
    }

    #[cfg(all(target_os = "linux", feature = "mapping"))]
    #[test]
    fn prepared_overlay_matches_materialized_namespace() -> Result<()> {
        use crate::{PreparedComposition, PreparedTree, ReferenceBlobProvider, TreeRecipe};
        let root = tree(&[(b"input", file()), (b"link", link(b"response"))])?;
        let input = PreparedTree::from_references(
            root.clone(),
            &ReferenceBlobProvider::new(|_| anyhow::bail!("unexpected content read")),
        )?;
        let recipe = TreeRecipe::union(root.root, [input.id()]);
        let snapshot = PreparedComposition::new(recipe, &[input])?.finish_namespace()?;
        let response = tree(&[(b"response", file())])?;
        let mut merged = root;
        merged.entries.extend(response.entries.clone());
        let expected = ManifestNamespace::new(&merged, BTreeMap::new())?;
        let overlay = ManifestNamespace::new_prepared(&snapshot, BTreeMap::new(), Some(response))?;
        let root_path = BuildPath::new(b"/".to_vec())?;
        assert_eq!(
            overlay.children(&root_path)?,
            expected.children(&root_path)?
        );
        for name in [
            b"/input".as_slice(),
            b"/response",
            b"/link",
            b"/missing",
            b"/response/child",
        ] {
            let path = BuildPath::new(name.to_vec())?;
            assert_eq!(
                overlay.object_identity_at(&path)?,
                expected.object_identity_at(&path)?
            );
        }
        assert!(
            !snapshot
                .manifest()
                .entries
                .contains_key(&TreePath::new(b"response".to_vec())?)
        );
        let shadow = tree(&[(b"input", file())])?;
        assert!(ManifestNamespace::new_prepared(&snapshot, BTreeMap::new(), Some(shadow)).is_err());
        let different_length = TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(b"payload"),
                size: 8,
            },
            metadata: TreeMetadata::compiler_file(0o644),
        };
        let conflict = tree(&[(b"response", different_length)])?;
        assert!(
            ManifestNamespace::new_prepared(&snapshot, BTreeMap::new(), Some(conflict)).is_err()
        );
        Ok(())
    }

    #[test]
    fn parent_callback_observes_actual_symlink_traversal() -> Result<()> {
        let root = tree(&[
            (b"base", directory()),
            (b"base/nested", directory()),
            (b"base/nested/child", directory()),
            (b"base/nested/file", file()),
            (b"base/alias", link(b"nested/child")),
        ])?;
        let ns = ManifestNamespace::new(&root, BTreeMap::new())?;
        let mut steps = Vec::new();
        let result = resolve_path_with_parent(
            &ObservedPath::new(b"/base/alias/../file".to_vec())?,
            ResolutionPolicy::ordinary(true),
            |path, from| {
                if let Some(from) = from {
                    steps.push((from.clone(), path.clone()));
                }
                ns.object_at(path)
            },
        )?;
        assert!(matches!(result, NamespaceLookup::Present { path, .. }
            if path.as_bytes() == b"/base/nested/file"));
        assert_eq!(
            steps,
            vec![(
                BuildPath::new(b"/base/nested/child".to_vec())?,
                BuildPath::new(b"/base/nested".to_vec())?,
            )]
        );
        Ok(())
    }

    #[test]
    fn descriptor_boundary_rebases_absolute_links_and_limits_parent_steps() -> Result<()> {
        let root = tree(&[
            (b"outside", file()),
            (b"base", directory()),
            (b"base/inside", file()),
            (b"base/link", link(b"/inside")),
            (b"base/escape", link(b"../outside")),
        ])?;
        let ns = ManifestNamespace::new(&root, BTreeMap::new())?;
        let base = BuildPath::new(b"/base".to_vec())?;
        let lookup = |operand: &[u8], policy| -> Result<_> {
            resolve_path(&ObservedPath::new(operand.to_vec())?, policy, |path| {
                ns.object_at(path)
            })
        };
        let rooted = ResolutionPolicy {
            boundary: Some(Boundary::Rooted(&base)),
            ..ResolutionPolicy::ordinary(true)
        };
        for operand in [b"/base/../inside".as_slice(), b"/base/link"] {
            assert!(
                matches!(lookup(operand, rooted)?, NamespaceLookup::Present {path, ..} if path.as_bytes() == b"/base/inside")
            );
        }
        let beneath = ResolutionPolicy {
            boundary: Some(Boundary::Beneath(&base)),
            ..rooted
        };
        for operand in [
            b"/base/../outside".as_slice(),
            b"/base/link",
            b"/base/escape",
        ] {
            assert!(matches!(
                lookup(operand, beneath)?,
                NamespaceLookup::Failed {
                    reason: LookupFailure::BoundaryEscape,
                    ..
                }
            ));
        }
        // A genuine absolute pathname is not a descriptor-relative
        // operand, even when both refer to the exact same file.
        assert!(matches!(
            lookup(b"/base/inside", beneath)?,
            NamespaceLookup::Present { .. }
        ));
        assert!(matches!(
            lookup(
                b"/base/inside",
                ResolutionPolicy {
                    boundary: Some(Boundary::BeneathAbsolute(&base)),
                    ..beneath
                }
            )?,
            NamespaceLookup::Failed {
                reason: LookupFailure::BoundaryEscape,
                ..
            }
        ));
        let no_links = ResolutionPolicy {
            no_symlinks: true,
            ..rooted
        };
        assert!(matches!(
            lookup(b"/base/link", no_links)?,
            NamespaceLookup::Failed {
                reason: LookupFailure::SymlinkLoop,
                ..
            }
        ));
        assert!(matches!(
            lookup(
                b"/base/link",
                ResolutionPolicy {
                    follow_final: false,
                    ..no_links
                }
            )?,
            NamespaceLookup::Present {
                object: ManifestObject::Entry(TreeEntry::Symlink { .. }),
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn resolves_traversal_and_aliases_before_classifying_missing_inputs() -> Result<()> {
        let root = tree(&[
            (b"a", directory()),
            (b"a/file", file()),
            (b"a/sub", directory()),
            (b"link", link(b"a/sub")),
            (
                b"alias",
                TreeEntry::Hardlink(TreePath::new(b"link".to_vec())?),
            ),
            (b"dangling", link(b"/absent")),
            (b"cycle", link(b"cycle")),
            (b"mounted", directory()),
        ])?;
        let mount = tree(&[(b"back", link(b"../a/file")), (b"child", file())])?;
        let namespace = ManifestNamespace::new(
            &root,
            BTreeMap::from([(BuildPath::new(b"/mounted".to_vec())?, &mount)]),
        )?;
        for (operand, expected) in [
            (b"/link/../file".as_slice(), b"/a/file".as_slice()),
            (b"/alias/../file", b"/a/file"),
            (b"/mounted/back", b"/a/file"),
            (b"/mounted/../a/file", b"/a/file"),
            (b"/../../a//./file", b"/a/file"),
        ] {
            let operand = ObservedPath::new(operand.to_vec())?;
            assert!(
                matches!(namespace.resolve(&operand, true)?, ManifestLookup::Present {path, object: ManifestObject::Entry(TreeEntry::File {..})} if path.as_bytes() == expected)
            );
        }
        for (operand, expected, failure) in [
            (
                b"/dangling".as_slice(),
                b"/absent".as_slice(),
                LookupFailure::Absent,
            ),
            (b"/a/file/..", b"/a/file", LookupFailure::NotDirectory),
            (b"/a/file/", b"/a/file", LookupFailure::NotDirectory),
            (b"/a/file/child", b"/a/file", LookupFailure::NotDirectory),
            (b"/cycle", b"/cycle", LookupFailure::SymlinkLoop),
            (b"/missing/sub", b"/missing", LookupFailure::Absent),
        ] {
            let operand = ObservedPath::new(operand.to_vec())?;
            assert_eq!(
                namespace.resolve(&operand, true)?,
                ManifestLookup::Failed {
                    path: BuildPath::new(expected.to_vec())?,
                    reason: failure,
                    final_component: operand.as_bytes() == b"/dangling",
                }
            );
        }
        let dangling = ObservedPath::new(b"/dangling".to_vec())?;
        assert!(matches!(
            namespace.resolve(&dangling, false)?,
            ManifestLookup::Present {
                object: ManifestObject::Entry(TreeEntry::Symlink { .. }),
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn directory_listing_does_not_skip_non_utf8_adjacent_children_or_expose_hidden_mount_entries()
    -> Result<()> {
        let root = tree(&[
            (b"a", directory()),
            (b"a/deep", directory()),
            (b"a/deep/file", file()),
            (b"a\x01", file()),
            (b"a0", file()),
            (b"a\xff", file()),
            (b"mnt", directory()),
            (b"mnt/hidden", file()),
        ])?;
        let mounted = tree(&[(b"visible", file())])?;
        let mount = BuildPath::new(b"/mnt".to_vec())?;
        let namespace = ManifestNamespace::new(&root, BTreeMap::from([(mount.clone(), &mounted)]))?;
        let names = |path: &BuildPath| -> Result<Vec<Vec<u8>>> {
            Ok(namespace
                .children(path)?
                .into_iter()
                .map(|(name, _)| name)
                .collect())
        };
        assert_eq!(
            names(&BuildPath::new(b"/".to_vec())?)?,
            [
                b"a".to_vec(),
                b"a\x01".to_vec(),
                b"a0".to_vec(),
                b"a\xff".to_vec(),
                b"mnt".to_vec()
            ]
        );
        assert_eq!(names(&mount)?, [b"visible".to_vec()]);
        Ok(())
    }
}
