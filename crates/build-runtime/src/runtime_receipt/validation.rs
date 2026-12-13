//! Reconcile an ordered execution receipt with the admitted root and caller.
//! No caller filesystem operation is performed by the worker.

use super::{
    DirectoryCursor, DirectoryEntry, LookupKind, LookupOutcome, MutationKind, ObservedPath,
    RuntimeObservation, RuntimeReceipt,
    namespace::{
        Boundary, LookupFailure, ManifestNamespace, NamespaceEntry, NamespaceLookup,
        ResolutionPolicy, child, resolve_path_with_parent,
    },
    overlay::{PathKind, PathState, RuntimeNode, RuntimeOverlay},
};
use crate::{BuildPath, ContentId, identity::typed_digest};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

/// A caller can supply a missing node, establish its absence, or identify
/// an explicitly private location which is not sourced from the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerEntry {
    Present(PathKind),
    Absent,
    Private,
}

/// Lazily capture exactly the caller nodes queried by runtime validation.
/// No recursion or inventory outside an observed directory is required.
pub trait CallerNamespace {
    /// Record an admitted caller node consumed by the actual attempt.
    /// Directory records require topology; named lookups require content.
    fn used(&mut self, _path: &BuildPath, _content: bool) {}

    /// Content consumed inside a qualified compiler source-loader scope.
    /// The default retains the ordinary dependency. A consumer which
    /// distinguishes roles must still retain independent opaque uses.
    /// The analysis flag is true only for a pre-analysis load whose
    /// exact operand belongs to the completed compiler inventory. This
    /// is source ownership evidence, not work-product dependency proof.
    fn used_compiler_source(&mut self, path: &BuildPath, _analyzed: bool) {
        self.used(path, true);
    }

    /// A named lookup consumes the inode's metadata, not necessarily
    /// its regular-file contents. The default retains full content for
    /// callers which do not support separate dependency identities.
    fn used_metadata(&mut self, path: &BuildPath) {
        self.used(path, true);
    }

    /// Explicit metadata consumption outside the compiler's source loader.
    /// Unlike incidental component traversal this can expose file size,
    /// timestamps or other attributes directly to native code.
    fn used_opaque_metadata(&mut self, path: &BuildPath) {
        self.used_metadata(path);
    }

    /// Retain the verified negative witnesses for composing independent attempts.
    fn negative_witnesses(&mut self, _paths: &BTreeSet<BuildPath>) {}

    /// Check that a real parent step preserves the caller projection.
    /// The observed namespace has already followed any symlink.
    ///
    /// # Errors
    /// The caller cannot qualify this projected parent relationship.
    fn parent_step(&mut self, _from: &BuildPath, _to: &BuildPath) -> Result<()> {
        Ok(())
    }

    /// Record the current immutable input if the caller has this name.
    /// # Errors
    /// The caller namespace cannot establish the exact entry.
    fn discover(&mut self, path: &BuildPath) -> Result<CallerEntry>;

    /// Discover a directory record's name and type without consuming file
    /// contents. Implementations may defer regular-file materialization.
    /// # Errors
    /// The caller namespace cannot establish the member.
    fn member(&mut self, path: &BuildPath) -> Result<CallerEntry> {
        self.discover(path)
    }

    /// Enumerate immediate caller names at a directory which was read.
    /// # Errors
    /// The directory snapshot cannot be established.
    fn children(&mut self, path: &BuildPath) -> Result<Vec<Vec<u8>>>;
}

impl<T: CallerNamespace + ?Sized> CallerNamespace for &mut T {
    fn used(&mut self, path: &BuildPath, content: bool) {
        (**self).used(path, content);
    }
    fn used_compiler_source(&mut self, path: &BuildPath, analyzed: bool) {
        (**self).used_compiler_source(path, analyzed);
    }
    fn used_metadata(&mut self, path: &BuildPath) {
        (**self).used_metadata(path);
    }
    fn used_opaque_metadata(&mut self, path: &BuildPath) {
        (**self).used_opaque_metadata(path);
    }
    fn negative_witnesses(&mut self, paths: &BTreeSet<BuildPath>) {
        (**self).negative_witnesses(paths);
    }
    fn parent_step(&mut self, from: &BuildPath, to: &BuildPath) -> Result<()> {
        (**self).parent_step(from, to)
    }
    fn discover(&mut self, path: &BuildPath) -> Result<CallerEntry> {
        (**self).discover(path)
    }
    fn member(&mut self, path: &BuildPath) -> Result<CallerEntry> {
        (**self).member(path)
    }
    fn children(&mut self, path: &BuildPath) -> Result<Vec<Vec<u8>>> {
        (**self).children(path)
    }
}

/// Successful reconciliation either extends the closure or authorizes reuse
/// of the exact root with these verified negative witnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validation {
    Retry,
    Verified(ContentId),
}

/// A membership observation cannot authorize materialized contents. A
/// complete observation satisfies either request for the rest of the replay.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DiscoveryLevel {
    Member,
    Complete,
}

struct DiscoveredEntry {
    level: DiscoveryLevel,
    entry: CallerEntry,
}

struct Reconciliation<'a, C> {
    overlay: RuntimeOverlay<'a>,
    mount_points: BTreeSet<BuildPath>,
    caller: C,
    discovered: BTreeMap<BuildPath, DiscoveredEntry>,
    members: &'a BTreeSet<BuildPath>,
    absence: BTreeSet<BuildPath>,
    enumerated: BTreeSet<BuildPath>,
    observed_directories: BTreeMap<BuildPath, (usize, Vec<Vec<u8>>)>,
    extended: bool,
    executed_images: Vec<RuntimeNode>,
    analyzed_sources: BTreeSet<&'a ObservedPath>,
    analysis_complete: bool,
}

impl<'a, C: CallerNamespace> Reconciliation<'a, C> {
    fn new(
        namespace: &'a ManifestNamespace<'a>,
        caller: C,
        private_mounts: &'a BTreeMap<BuildPath, crate::TreeManifest>,
        members: &'a BTreeSet<BuildPath>,
    ) -> Result<Self> {
        let mut overlay = RuntimeOverlay::new(namespace);
        overlay.mount_private(private_mounts)?;
        Ok(Self::from_overlay(
            overlay,
            namespace.mount_points().clone(),
            caller,
            members,
        ))
    }

    const fn from_overlay(
        overlay: RuntimeOverlay<'a>,
        mount_points: BTreeSet<BuildPath>,
        caller: C,
        members: &'a BTreeSet<BuildPath>,
    ) -> Self {
        Self {
            overlay,
            mount_points,
            caller,
            discovered: BTreeMap::new(),
            members,
            absence: BTreeSet::new(),
            enumerated: BTreeSet::new(),
            observed_directories: BTreeMap::new(),
            extended: false,
            executed_images: Vec::new(),
            analyzed_sources: BTreeSet::new(),
            analysis_complete: false,
        }
    }

    fn replay<'b>(
        &mut self,
        observations: impl IntoIterator<Item = &'b RuntimeObservation>,
    ) -> Result<()> {
        for observation in observations {
            self.observe(observation)
                .with_context(|| format!("runtime observation {observation:?}"))?;
        }
        Ok(())
    }

    fn discover(
        &mut self,
        path: &BuildPath,
        level: DiscoveryLevel,
        record_absence: bool,
    ) -> Result<CallerEntry> {
        let entry = if let Some(cached) = self
            .discovered
            .get(path)
            .filter(|cached| cached.level >= level)
        {
            cached.entry.clone()
        } else {
            let entry = match level {
                DiscoveryLevel::Member => self.caller.member(path)?,
                DiscoveryLevel::Complete => self.caller.discover(path)?,
            };
            self.extended |= matches!(entry, CallerEntry::Present(_));
            // Promotion replaces weaker evidence, rather than retaining
            // two copies of the path and its now superseded observation.
            self.discovered.insert(
                path.clone(),
                DiscoveredEntry {
                    level,
                    entry: entry.clone(),
                },
            );
            entry
        };
        if record_absence && entry == CallerEntry::Absent {
            self.absence.insert(path.clone());
        }
        Ok(entry)
    }

    fn lookup(
        &mut self,
        path: &ObservedPath,
        policy: ResolutionPolicy<'_>,
    ) -> Result<NamespaceLookup<RuntimeNode>> {
        self.lookup_with_creation(path, policy, false)
    }

    fn materialize_member(&mut self, node: &RuntimeNode) -> Result<()> {
        if let Some(origin) = &node.origin
            && self.members.contains(origin)
        {
            ensure!(
                self.discover(origin, DiscoveryLevel::Complete, true)?
                    == CallerEntry::Present(PathKind::File),
                "directory member changed before materialization"
            );
        }
        Ok(())
    }

    fn lookup_with_creation(
        &mut self,
        path: &ObservedPath,
        policy: ResolutionPolicy<'_>,
        creation: bool,
    ) -> Result<NamespaceLookup<RuntimeNode>> {
        // Any actual lookup (including failed access, metadata or traversal
        // through a regular-file prefix) promotes a membership-only inode.
        // Never approve execution which could have observed placeholder bytes
        // or metadata. Directory enumeration does not perform this promotion.
        let observed = resolve_path_with_parent(path, policy, |path, from| {
            if let Some(from) = from {
                self.caller.parent_step(from, path)?;
            }
            Ok(match self.overlay.entry(path)? {
                PathState::Present(node) => {
                    if let Some(origin) = &node.origin {
                        self.caller.used_metadata(origin);
                    }
                    self.materialize_member(&node)?;
                    Some(node)
                }
                PathState::CallerAbsent(_) | PathState::PrivateAbsent => None,
            })
        })?;
        if let NamespaceLookup::Failed {
            path: missing,
            reason: LookupFailure::Absent,
            final_component,
        } = &observed
        {
            // The final name allocated by a successful creation is a
            // precondition, not a selected input. Recheck that precondition
            // on every receipt replay, but do not salt identity with a new
            // random name. Earlier ordinary negative probes remain keyed.
            let created_origin = if creation && *final_component {
                match self.overlay.entry(missing)? {
                    PathState::CallerAbsent(origin) => Some(origin),
                    _ => None,
                }
            } else {
                None
            };
            // Keep hypothetical traversal separate from actual overlay.
            // Admit missing regular names before their contents: an earlier
            // candidate can change control flow and make a later failed
            // lookup irrelevant. Only an attempt that actually saw the
            // member may promote it to a full input.
            resolve_path_with_parent(path, policy, |path, from| {
                if let Some(from) = from {
                    self.caller.parent_step(from, path)?;
                }
                Ok(match self.overlay.entry(path)? {
                    PathState::Present(node) => {
                        self.materialize_member(&node)?;
                        Some(node.kind)
                    }
                    PathState::PrivateAbsent => None,
                    PathState::CallerAbsent(origin) => {
                        match self.discover(
                            &origin,
                            DiscoveryLevel::Member,
                            created_origin.as_ref() != Some(&origin),
                        )? {
                            CallerEntry::Present(kind) => Some(kind),
                            CallerEntry::Absent | CallerEntry::Private => None,
                        }
                    }
                })
            })?;
        }
        Ok(observed)
    }

    fn present(
        &mut self,
        path: &ObservedPath,
        follow_final: bool,
    ) -> Result<(BuildPath, RuntimeNode)> {
        let NamespaceLookup::Present { path, object } =
            self.lookup(path, ResolutionPolicy::ordinary(follow_final))?
        else {
            anyhow::bail!("successful observation has no runtime inode: {path:?}");
        };
        if let Some(origin) = &object.origin {
            self.caller.used(origin, true);
        }
        Ok((path, object))
    }

    fn absent_destination(&mut self, path: &ObservedPath) -> Result<BuildPath> {
        let NamespaceLookup::Failed {
            path: missing,
            reason: LookupFailure::Absent,
            ..
        } = self.lookup_with_creation(path, ResolutionPolicy::ordinary(false), true)?
        else {
            anyhow::bail!("successful creation does not name an absent entry: {path:?}");
        };
        // A missing ancestor may have the same basename as the destination.
        // Resolve the original parent operand before validating the missing
        // final component; do not strip traversal or symlink semantics.
        let (parent, name) = creation_parent(path)?;
        let (parent, node) = self.present(&parent, true)?;
        ensure!(
            node.kind.is_directory() && child(&parent, name)? == missing,
            "creation has missing parent: {path:?}"
        );
        Ok(missing)
    }

    fn observe_directory_membership(
        &mut self,
        directory: &BuildPath,
        node: &RuntimeNode,
    ) -> Result<()> {
        if let Some(origin) = &node.origin
            && self.enumerated.insert(origin.clone())
        {
            // Enumerating a caller directory establishes its immediate
            // membership, including candidates the worker could not see.
            // New files are captured only in this actually read directory.
            for name in self.caller.children(origin)? {
                let current = child(directory, &name)?;
                if let PathState::CallerAbsent(path) = self.overlay.entry(&current)? {
                    self.discover(&path, DiscoveryLevel::Member, false)?;
                }
            }
        }
        // A partial stream still depends on the admitted directory order
        // and all its immediate members. Do not retain descendant bytes.
        let revision = self.overlay.revision();
        if self
            .observed_directories
            .get(directory)
            .is_none_or(|(current, _)| *current != revision)
        {
            let mut names = vec![b".".to_vec(), b"..".to_vec()];
            for name in self.overlay.children(directory)? {
                if let PathState::Present(node) = self.overlay.entry(&child(directory, &name)?)?
                    && let Some(origin) = &node.origin
                {
                    self.caller.used(origin, false);
                }
                names.push(name);
            }
            self.observed_directories
                .insert(directory.clone(), (revision, names));
        }
        Ok(())
    }

    fn directory_extent(&mut self, path: &ObservedPath, extent: u64) -> Result<()> {
        let (directory, node) = self.present(path, true)?;
        ensure!(node.kind.is_directory(), "extent of a non-directory");
        ensure!(
            !super::kernel::mounted(&directory),
            "kernel directory extent is not canonical"
        );
        self.observe_directory_membership(&directory, &node)?;
        let (_, names) = self
            .observed_directories
            .get(&directory)
            .context("missing observed directory")?;
        ensure!(
            extent == u64::try_from(names.len())?,
            "canonical directory extent differs from admitted membership"
        );
        Ok(())
    }

    fn directory(
        &mut self,
        path: &ObservedPath,
        entries: &[DirectoryEntry],
        cursor: DirectoryCursor,
        end: bool,
    ) -> Result<()> {
        let (directory, node) = self.present(path, true)?;
        ensure!(node.kind.is_directory(), "enumeration of a non-directory");
        if super::kernel::mounted(&directory) {
            // The returned directory records are kernel-platform topology;
            // names of descriptors (including pipes and sockets) are not
            // caller filesystem objects. Subsequent named accesses still
            // require their own lookup evidence.
            ensure!(
                node.origin.is_none(),
                "kernel directory has caller provenance"
            );
            return Ok(());
        }
        self.observe_directory_membership(&directory, &node)?;
        for entry in entries {
            if matches!(entry.name.as_slice(), b"." | b"..") {
                ensure!(
                    matches!(entry.kind, 0 | libc::DT_DIR),
                    "invalid dot directory record"
                );
                continue;
            }
            let PathState::Present(node) = self.overlay.entry(&child(&directory, &entry.name)?)?
            else {
                anyhow::bail!(
                    "directory record not present in the runtime namespace: {:?}",
                    entry.name
                );
            };
            let kind = match node.kind {
                PathKind::Directory => libc::DT_DIR,
                PathKind::File => libc::DT_REG,
                PathKind::Symlink(_)
                | PathKind::MagicLink(_)
                | PathKind::AnonymousLink(_)
                | PathKind::ExternalFileLink(_)
                | PathKind::DescriptorLink { .. } => libc::DT_LNK,
                PathKind::CharacterDevice => libc::DT_CHR,
                PathKind::Fifo => libc::DT_FIFO,
                PathKind::Socket => libc::DT_SOCK,
            };
            ensure!(
                entry.kind == 0 || entry.kind == kind,
                "directory entry type changed"
            );
        }
        let (_, names) = self
            .observed_directories
            .get(&directory)
            .context("missing observed directory")?;
        let start = usize::try_from(cursor.start)?;
        let remaining = names.get(start..).unwrap_or_default();
        ensure!(
            cursor.next
                == cursor
                    .start
                    .checked_add(i64::try_from(entries.len())?)
                    .context("directory cursor overflow")?
                && if end {
                    remaining.is_empty()
                } else {
                    entries.len() <= remaining.len()
                        && entries
                            .iter()
                            .zip(remaining)
                            .all(|(entry, name)| entry.name == *name)
                },
            "canonical directory page differs from actual admitted membership: {directory:?}"
        );
        Ok(())
    }

    fn missing_exec_interpreters(
        &mut self,
        invoked: &NamespaceLookup<RuntimeNode>,
        chain: &[ObservedPath],
    ) -> Result<()> {
        ensure!(
            matches!(invoked, NamespaceLookup::Present { object, .. } if object.kind == PathKind::File),
            "interpreter chain without a resolved executable"
        );
        let (missing, preceding) = chain.split_last().context("missing interpreter evidence")?;
        for interpreter in preceding {
            let (_, node) = self.present(interpreter, true)?;
            ensure!(
                node.kind == PathKind::File,
                "exec interpreter is not a regular file"
            );
        }
        let lookup = self.lookup(missing, ResolutionPolicy::ordinary(true))?;
        ensure!(
            matches!(
                lookup,
                NamespaceLookup::Failed {
                    reason: LookupFailure::Absent,
                    ..
                }
            ),
            "missing exec interpreter contradicts admitted topology"
        );
        Ok(())
    }

    fn record_lookup_content(
        &mut self,
        path: &ObservedPath,
        kind: &LookupKind,
        outcome: &LookupOutcome,
        source_access: Option<super::source_protocol::SourceAccess>,
        observed: &NamespaceLookup<RuntimeNode>,
    ) {
        // An open may supply file bytes (including via a later mmap).
        // O_PATH and metadata/access probes can only consume inode
        // attributes. A failed exec can inspect the executable format.
        if matches!(kind, LookupKind::Metadata { .. })
            && matches!(outcome, LookupOutcome::Success { .. })
            && (source_access.is_none() || self.analysis_complete)
            && let NamespaceLookup::Present { object, .. } = observed
            && let Some(origin) = &object.origin
        {
            self.caller.used_opaque_metadata(origin);
        }
        let consumes_content = match kind {
            LookupKind::Open { flags, .. } => {
                *flags & libc::O_PATH as u64 == 0
                    && matches!(outcome, LookupOutcome::Success { .. })
            }
            LookupKind::Execute { .. } => true,
            _ => false,
        };
        if consumes_content
            && let NamespaceLookup::Present { object, .. } = observed
            && let Some(origin) = &object.origin
        {
            if source_access.is_some() {
                self.caller.used_compiler_source(
                    origin,
                    !self.analysis_complete && self.analyzed_sources.contains(path),
                );
            } else {
                self.caller.used(origin, true);
            }
        }
    }

    fn lookup_observation(
        &mut self,
        path: &ObservedPath,
        kind: &LookupKind,
        outcome: &LookupOutcome,
        source_access: Option<super::source_protocol::SourceAccess>,
    ) -> Result<()> {
        let mount_points = self.mount_points.clone();
        let mut policy = lookup_policy(kind)?;
        if matches!(kind, LookupKind::Open { resolve, .. } if resolve & libc::RESOLVE_NO_XDEV != 0)
        {
            policy.mount_points = Some(&mount_points);
        }
        let creation =
            matches!(kind, LookupKind::Open { flags, .. } if flags & libc::O_CREAT as u64 != 0);
        let observed = self.lookup_with_creation(path, policy, creation)?;
        self.record_lookup_content(path, kind, outcome, source_access, &observed);

        match outcome {
            LookupOutcome::Error(errno) => {
                if let LookupKind::Execute {
                    missing_interpreters,
                    inaccessible_script,
                    ..
                } = kind
                    && (!missing_interpreters.is_empty() || *inaccessible_script)
                {
                    ensure!(
                        *errno == libc::ENOENT
                            && missing_interpreters.len() <= 8
                            && (!*inaccessible_script || missing_interpreters.is_empty()),
                        "invalid failed executable interpreter evidence"
                    );
                    if *inaccessible_script {
                        ensure!(
                            matches!(observed, NamespaceLookup::Present { object, .. } if object.kind == PathKind::File),
                            "inaccessible script does not name an admitted file"
                        );
                        return Ok(());
                    }
                    return self.missing_exec_interpreters(&observed, missing_interpreters);
                }
                validate_error(&observed, *errno, kind)
            }
            LookupOutcome::Success {
                resolved,
                link,
                opened,
            } => {
                let node = match observed {
                    NamespaceLookup::Present { path, object } => {
                        validate_success(&path, &object, kind, resolved.as_ref(), link.as_deref())?;
                        if matches!(kind, LookupKind::Open { flags, .. } if flags & libc::O_TMPFILE as u64 == libc::O_TMPFILE as u64)
                        {
                            // An allocation whose descriptor was already closed
                            // cannot participate in any later descriptor operation.
                            if opened.is_some() {
                                self.overlay.unnamed_file(Some(path))
                            } else {
                                object
                            }
                        } else {
                            object
                        }
                    }
                    NamespaceLookup::Failed {
                        path: missing,
                        reason: LookupFailure::Absent,
                        final_component: true,
                    } if matches!(kind, LookupKind::Open { flags, .. } if flags & libc::O_CREAT as u64 != 0) =>
                    {
                        let resolved = resolved
                            .as_ref()
                            .context("created file has no descriptor path")?;
                        ensure!(
                            resolved.as_bytes() == missing.as_bytes(),
                            "creation did not reach missing component"
                        );
                        self.overlay.create(missing.clone(), PathKind::File);
                        let PathState::Present(node) = self.overlay.entry(&missing)? else {
                            anyhow::bail!("created inode unavailable")
                        };
                        node
                    }
                    NamespaceLookup::Failed { .. } => anyhow::bail!(
                        "successful runtime lookup contradicts admitted topology: {path:?}"
                    ),
                };
                if let Some(opened) = opened {
                    self.overlay.remember_descriptor(*opened, node)?;
                }
                Ok(())
            }
        }
    }

    fn failed_mutation(
        &mut self,
        path: &ObservedPath,
        target: Option<&ObservedPath>,
        kind: &MutationKind,
        errno: i32,
    ) -> Result<()> {
        let creates_path = matches!(
            kind,
            MutationKind::CreateDirectory
                | MutationKind::CreateNode { .. }
                | MutationKind::Symlink { .. }
        );
        let lookup = self.lookup_with_creation(
            path,
            ResolutionPolicy::ordinary(mutation_follows(kind)),
            creates_path,
        )?;
        if let Some(target) = target {
            // A failed output allocation still checks the caller for
            // shadowing, but its final destination name is not an
            // independent negative search. In particular a cross-mount
            // hardlink can fail before the compiler copies the same
            // bytes to a freshly allocated output.
            let creates_target = match kind {
                MutationKind::Hardlink { .. } => true,
                MutationKind::Rename { flags } => flags & u64::from(libc::RENAME_EXCHANGE) == 0,
                _ => false,
            };
            self.lookup_with_creation(target, ResolutionPolicy::ordinary(false), creates_target)?;
        }
        // Mutation errors may depend on both operands and write policy;
        // the immutable root, recorded predecessors and operation
        // semantics establish those outcomes. Check source absence
        // where the kernel must resolve it.
        if errno == libc::ENOENT && target.is_none() && !creates_path {
            ensure!(
                matches!(
                    lookup,
                    NamespaceLookup::Failed {
                        reason: LookupFailure::Absent,
                        ..
                    }
                ),
                "mutation ENOENT contradicts admitted topology"
            );
        }
        Ok(())
    }

    fn mutation(
        &mut self,
        path: &ObservedPath,
        target: Option<&ObservedPath>,
        kind: &MutationKind,
        outcome: &LookupOutcome,
    ) -> Result<()> {
        if let LookupOutcome::Error(errno) = outcome {
            return self.failed_mutation(path, target, kind, *errno);
        }
        match kind {
            MutationKind::CreateDirectory => {
                let destination = self.absent_destination(path)?;
                self.overlay.create(destination, PathKind::Directory);
            }
            MutationKind::CreateNode { mode } => {
                let destination = self.absent_destination(path)?;
                let kind = match mode & libc::S_IFMT {
                    0 | libc::S_IFREG => PathKind::File,
                    libc::S_IFIFO => PathKind::Fifo,
                    libc::S_IFSOCK => PathKind::Socket,
                    _ => anyhow::bail!("unsupported created special inode"),
                };
                self.overlay.create(destination, kind);
            }
            MutationKind::Symlink { target } => {
                let destination = self.absent_destination(path)?;
                self.overlay
                    .create(destination, PathKind::Symlink(target.clone()));
            }
            MutationKind::Remove => {
                let (path, _) = self.present(path, false)?;
                self.overlay.remove(path);
            }
            MutationKind::Rename { flags } => {
                let (source, _) = self.present(path, false)?;
                let target = target.context("missing rename destination")?;
                let destination = match self.lookup_with_creation(
                    target,
                    ResolutionPolicy::ordinary(false),
                    true,
                )? {
                    NamespaceLookup::Present { path, .. } => path,
                    NamespaceLookup::Failed {
                        reason: LookupFailure::Absent,
                        ..
                    } => self.absent_destination(target)?,
                    NamespaceLookup::Failed { .. } => {
                        anyhow::bail!("invalid successful rename destination")
                    }
                };
                ensure!(
                    flags & !u64::from(libc::RENAME_NOREPLACE | libc::RENAME_EXCHANGE) == 0,
                    "unsupported successful rename flags"
                );
                self.overlay.rename(
                    source,
                    destination,
                    flags & u64::from(libc::RENAME_EXCHANGE) != 0,
                )?;
            }
            MutationKind::Hardlink { flags } => {
                let (_, source) =
                    self.present(path, flags & libc::AT_SYMLINK_FOLLOW as u64 != 0)?;
                let destination =
                    self.absent_destination(target.context("missing hardlink destination")?)?;
                self.overlay.link_node(source, destination);
            }
            MutationKind::Truncate | MutationKind::Metadata { .. } => {
                self.present(path, mutation_follows(kind))?;
            }
        }
        Ok(())
    }

    fn install_kernel_entries(
        &mut self,
        kernel_entries: &BTreeMap<BuildPath, PathKind>,
    ) -> Result<()> {
        self.overlay.kernel_entries(kernel_entries);
        // A magic link target must be an admitted or generated
        // namespace object, not an arbitrary worker-host filename.
        for (path, entry) in kernel_entries {
            if let PathKind::DescriptorLink { opened, .. } = entry
                && super::kernel::executable_link_name(path)
            {
                let node = self.overlay.descriptor(*opened)?;
                ensure!(
                    self.executed_images
                        .iter()
                        .any(|image| image.same_inode(node)),
                    "process executable link does not refer to an observed image"
                );
            }
            let PathKind::MagicLink(target) = entry else {
                continue;
            };
            let target_path = ObservedPath::new(target.clone())?;
            let (_, target) = self.present(&target_path, true)?;
            let name = path.as_bytes();
            if name.ends_with(b"/exe") {
                ensure!(
                    self.executed_images
                        .iter()
                        .any(|image| image.same_inode(&target)),
                    "process executable link does not refer to an observed image"
                );
            } else if name.ends_with(b"/cwd") {
                ensure!(
                    target.kind.is_directory(),
                    "process cwd link is not a directory"
                );
            } else if name.ends_with(b"/root") {
                ensure!(
                    target_path.as_bytes() == b"/",
                    "process root link escaped the execution root"
                );
            }
        }
        Ok(())
    }

    fn executed(
        &mut self,
        image: &ObservedPath,
        chain: &[ObservedPath],
        interpreter: Option<&ObservedPath>,
        opened: u64,
    ) -> Result<()> {
        let (last, scripts) = chain
            .split_last()
            .context("missing executed image selection")?;
        for executable in scripts.iter().chain(interpreter) {
            let (_, node) = self.present(executable, true)?;
            ensure!(
                node.kind == PathKind::File,
                "executed dependency is not a regular file"
            );
        }
        let (path, installed) = self.present(last, true)?;
        ensure!(
            installed.kind == PathKind::File,
            "installed executable is not a regular file"
        );
        ensure!(
            installed.resolved_spelling(&path) == image.as_bytes(),
            "installed image contradicts executable selection"
        );
        self.overlay
            .remember_descriptor(opened, installed.clone())?;
        self.executed_images.push(installed);
        Ok(())
    }

    fn observe(&mut self, observation: &RuntimeObservation) -> Result<()> {
        match observation {
            RuntimeObservation::SourceStartupBegin { .. }
            | RuntimeObservation::SourceStartupEnd { .. }
            | RuntimeObservation::AnalyzedSource { .. }
            | RuntimeObservation::CompilationComplete => Ok(()),
            RuntimeObservation::AnalysisComplete => {
                self.analysis_complete = true;
                Ok(())
            }
            RuntimeObservation::DescriptorMetadata {
                opened,
                source_access,
            } => {
                let node = self.overlay.descriptor(*opened)?;
                if let Some(origin) = &node.origin {
                    if source_access.is_none() || self.analysis_complete {
                        self.caller.used_opaque_metadata(origin);
                    } else {
                        self.caller.used_metadata(origin);
                    }
                }
                Ok(())
            }
            RuntimeObservation::AnonymousFile { opened } => {
                let node = self.overlay.unnamed_file(None);
                self.overlay.remember_descriptor(*opened, node)
            }
            RuntimeObservation::Lookup {
                path,
                kind,
                source_access,
                outcome,
                kernel_entries,
            } => {
                self.install_kernel_entries(kernel_entries)?;
                let role = source_access
                    .filter(|role| *role != super::source_protocol::SourceAccess::Startup);
                let result = self.lookup_observation(path, kind, outcome, role);
                self.overlay.kernel_entries(&BTreeMap::new());
                result
            }
            RuntimeObservation::Directory {
                path,
                entries,
                kernel_entries,
                cursor,
                end,
            } => {
                self.install_kernel_entries(kernel_entries)?;
                let result = self.directory(path, entries, *cursor, *end);
                self.overlay.kernel_entries(&BTreeMap::new());
                result
            }
            RuntimeObservation::DirectoryExtent {
                path,
                extent,
                kernel_entries,
            } => {
                self.install_kernel_entries(kernel_entries)?;
                let result = self.directory_extent(path, *extent);
                self.overlay.kernel_entries(&BTreeMap::new());
                result
            }
            RuntimeObservation::Mutation {
                path,
                target,
                kind,
                outcome,
                kernel_entries,
            } => {
                self.install_kernel_entries(kernel_entries)?;
                let result = self.mutation(path, target.as_ref(), kind, outcome);
                self.overlay.kernel_entries(&BTreeMap::new());
                result
            }
            RuntimeObservation::Executed {
                image,
                chain,
                interpreter,
                opened,
                kernel_entries,
                ..
            } => {
                self.install_kernel_entries(kernel_entries)?;
                let result = self.executed(image, chain, interpreter.as_ref(), *opened);
                self.overlay.kernel_entries(&BTreeMap::new());
                result
            }
        }
    }
}

pub(crate) fn mutation_follows(kind: &MutationKind) -> bool {
    matches!(
        kind,
        MutationKind::Truncate | MutationKind::Metadata { follow_final: true }
    ) || matches!(kind, MutationKind::Hardlink { flags } if flags & libc::AT_SYMLINK_FOLLOW as u64 != 0)
}

fn creation_parent(path: &ObservedPath) -> Result<(ObservedPath, &[u8])> {
    let bytes = path.as_bytes();
    let end = bytes
        .iter()
        .rposition(|byte| *byte != b'/')
        .context("creation at filesystem root")?
        + 1;
    let prefix = &bytes[..end];
    let split = prefix
        .iter()
        .rposition(|byte| *byte == b'/')
        .context("missing creation parent")?;
    let name = &prefix[split + 1..];
    ensure!(
        !matches!(name, b"." | b".."),
        "invalid creation destination"
    );
    Ok((ObservedPath::new(prefix[..split.max(1)].to_vec())?, name))
}

pub(crate) fn lookup_policy(kind: &LookupKind) -> Result<ResolutionPolicy<'_>> {
    let follow = match kind {
        LookupKind::Open { flags, .. } => {
            flags & libc::O_NOFOLLOW as u64 == 0
                && flags & (libc::O_CREAT | libc::O_EXCL) as u64
                    != (libc::O_CREAT | libc::O_EXCL) as u64
        }
        LookupKind::Metadata { flags, .. } | LookupKind::Access { flags, .. } => {
            flags & libc::AT_SYMLINK_NOFOLLOW as u64 == 0
        }
        LookupKind::Execute {
            flags,
            by_descriptor,
            ..
        } => *by_descriptor || flags & libc::AT_SYMLINK_NOFOLLOW as u64 == 0,
        LookupKind::Readlink { .. } => false,
        LookupKind::Enumerate | LookupKind::ChangeDirectory | LookupKind::Filesystem => true,
    };
    let mut policy = ResolutionPolicy::ordinary(follow);
    if let LookupKind::Open {
        resolve,
        boundary,
        absolute_operand,
        ..
    } = kind
    {
        ensure!(
            resolve
                & !(libc::RESOLVE_IN_ROOT
                    | libc::RESOLVE_BENEATH
                    | libc::RESOLVE_NO_SYMLINKS
                    | libc::RESOLVE_NO_MAGICLINKS
                    | libc::RESOLVE_CACHED
                    | libc::RESOLVE_NO_XDEV)
                == 0,
            "unmodeled openat2 resolution policy"
        );
        policy.no_symlinks = resolve & libc::RESOLVE_NO_SYMLINKS != 0;
        policy.no_magic_links = resolve
            & (libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_BENEATH | libc::RESOLVE_IN_ROOT)
            != 0;
        policy.boundary = match boundary {
            Some(path) if resolve & libc::RESOLVE_IN_ROOT != 0 => Some(Boundary::Rooted(path)),
            Some(path) if resolve & libc::RESOLVE_BENEATH != 0 => Some(if *absolute_operand {
                Boundary::BeneathAbsolute(path)
            } else {
                Boundary::Beneath(path)
            }),
            Some(path) if resolve & libc::RESOLVE_NO_XDEV != 0 && !absolute_operand => {
                policy.start = Some(path);
                None
            }
            None if resolve & (libc::RESOLVE_IN_ROOT | libc::RESOLVE_BENEATH) == 0
                && (resolve & libc::RESOLVE_NO_XDEV == 0 || *absolute_operand) =>
            {
                None
            }
            _ => anyhow::bail!("invalid openat2 boundary"),
        };
    }
    Ok(policy)
}

fn validate_error(
    lookup: &NamespaceLookup<RuntimeNode>,
    errno: i32,
    kind: &LookupKind,
) -> Result<()> {
    let reason = match errno {
        libc::ENOENT => LookupFailure::Absent,
        libc::ENOTDIR => LookupFailure::NotDirectory,
        libc::ELOOP => LookupFailure::SymlinkLoop,
        libc::ENAMETOOLONG => LookupFailure::NameTooLong,
        libc::EXDEV => LookupFailure::BoundaryEscape,
        // These failures do not imply absence. Their existing immutable
        // dependencies and operation semantics remain part of the key.
        _ => return Ok(()),
    };
    if let NamespaceLookup::Failed { reason: actual, .. } = lookup {
        ensure!(
            *actual == reason,
            "failed lookup contradicts admitted topology: {lookup:?}, errno {errno}"
        );
    } else if let NamespaceLookup::Present { object, .. } = lookup {
        // The operation may impose a requirement beyond traversal.
        let operation_error = match kind {
            LookupKind::Open { flags, resolve, .. } => {
                (errno == libc::ENOTDIR
                    && flags & libc::O_DIRECTORY as u64 != 0
                    && !object.kind.is_directory())
                    || (errno == libc::ELOOP
                        && object.kind.symlink_target().is_some()
                        && (flags & libc::O_NOFOLLOW as u64 != 0
                            || resolve & libc::RESOLVE_NO_SYMLINKS != 0))
            }
            LookupKind::ChangeDirectory | LookupKind::Enumerate => {
                errno == libc::ENOTDIR && !object.kind.is_directory()
            }
            LookupKind::Execute { flags, .. } => {
                errno == libc::ELOOP
                    && flags & libc::AT_SYMLINK_NOFOLLOW as u64 != 0
                    && object.kind.symlink_target().is_some()
            }
            // exec can fail ENOENT because an interpreter is absent. The
            // observer must report the interpreter lookup separately before
            // that failure can be approved.
            _ => false,
        };
        ensure!(
            operation_error,
            "lookup error is not established by admitted topology: {lookup:?}, errno {errno}"
        );
    }
    Ok(())
}

fn validate_success(
    path: &BuildPath,
    node: &RuntimeNode,
    kind: &LookupKind,
    resolved: Option<&ObservedPath>,
    link: Option<&[u8]>,
) -> Result<()> {
    if matches!(kind, LookupKind::Open { flags, .. } if flags & libc::O_TMPFILE as u64 == libc::O_TMPFILE as u64)
    {
        ensure!(
            node.kind.is_directory(),
            "unnamed temporary file requires a directory"
        );
        return Ok(());
    }
    if let Some(resolved) = resolved {
        ensure!(
            resolved.as_bytes() == node.resolved_spelling(path),
            "descriptor resolved to another inode spelling"
        );
    }
    match kind {
        LookupKind::Readlink { capacity } => {
            let target = node
                .kind
                .symlink_target()
                .context("successful readlink on a non-link")?;
            let length = usize::try_from(*capacity)
                .unwrap_or(usize::MAX)
                .min(target.len());
            ensure!(link == Some(&target[..length]), "readlink target changed");
        }
        LookupKind::Open { flags, .. } => {
            ensure!(
                flags & libc::O_DIRECTORY as u64 == 0 || node.kind.is_directory(),
                "open directory requirement not met"
            );
            ensure!(
                flags & (libc::O_CREAT | libc::O_EXCL) as u64
                    != (libc::O_CREAT | libc::O_EXCL) as u64,
                "exclusive creation reused an existing inode"
            );
        }
        LookupKind::ChangeDirectory | LookupKind::Enumerate => ensure!(
            node.kind.is_directory(),
            "directory lookup reached a non-directory"
        ),
        LookupKind::Metadata { .. }
        | LookupKind::Access { .. }
        | LookupKind::Execute { .. }
        | LookupKind::Filesystem => {}
    }
    Ok(())
}

/// Replay actual execution against the exact admitted namespace.
///
/// The caller records any new immutable nodes while resolving absent
/// names; if any exist, this attempt must be discarded. Final evidence
/// binds negative caller lookups, not incidental generated inode names.
///
/// # Errors
/// Malformed or inconsistent receipt, unsupported semantics, or a caller
/// namespace that cannot establish an input.
pub fn reconcile<'a>(
    namespace: &'a ManifestNamespace<'a>,
    caller: &mut impl CallerNamespace,
    receipt: &'a RuntimeReceipt,
    authorized_private_mounts: &BTreeSet<BuildPath>,
    members: &'a BTreeSet<BuildPath>,
) -> Result<Validation> {
    receipt.validate()?;
    ensure!(
        receipt.private_mounts.keys().eq(authorized_private_mounts),
        "runtime receipt private mounts differ from execution contract"
    );
    let mut replay = Reconciliation::new(namespace, caller, &receipt.private_mounts, members)?;
    replay.analyzed_sources = receipt.analyzed_sources().unwrap_or_default();
    let probes = super::installation::qualified_probes(receipt);
    replay.replay(
        receipt
            .observations
            .iter()
            .enumerate()
            .filter_map(|(index, observation)| (!probes.contains(&index)).then_some(observation)),
    )?;
    if replay.extended {
        return Ok(Validation::Retry);
    }
    replay.caller.negative_witnesses(&replay.absence);
    Ok(Validation::Verified(absence_identity(&replay.absence)?))
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
struct AdmittedOnly;

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl CallerNamespace for AdmittedOnly {
    fn discover(&mut self, _: &BuildPath) -> Result<CallerEntry> {
        Ok(CallerEntry::Private)
    }

    fn children(&mut self, _: &BuildPath) -> Result<Vec<Vec<u8>>> {
        Ok(Vec::new())
    }
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
/// Apply each completed topology operation once on the worker. The origin
/// still independently reconciles the receipt; this replay only provides
/// the same semantic inode identities to the compiler's syscall ABI.
pub(crate) struct LiveReplay(Reconciliation<'static, AdmittedOnly>);

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl LiveReplay {
    pub(crate) fn new(
        namespace: &ManifestNamespace<'_>,
        private_mounts: &BTreeMap<BuildPath, crate::TreeManifest>,
    ) -> Result<Self> {
        static NO_MEMBERS: BTreeSet<BuildPath> = BTreeSet::new();
        Ok(Self(Reconciliation::from_overlay(
            RuntimeOverlay::owned(namespace.clone().into_owned(), private_mounts.clone())?,
            namespace.mount_points().clone(),
            AdmittedOnly,
            &NO_MEMBERS,
        )))
    }

    pub(crate) fn shadowed_link_operands(
        &self,
        missing: &BTreeSet<ObservedPath>,
    ) -> Result<BTreeSet<ObservedPath>> {
        shadowed_operands(&self.0.overlay, missing)
    }

    pub(crate) fn extend_root(&mut self, next: &crate::TreeManifest) -> Result<()> {
        self.0.overlay.extend_root(next)
    }

    pub(crate) fn record(&mut self, observation: &RuntimeObservation) -> Result<()> {
        // Read-only operations cannot affect inode topology. Reserved
        // blocking opens are handled by the observer before reaching here.
        if matches!(
            observation,
            RuntimeObservation::Executed { .. }
                | RuntimeObservation::AnonymousFile { .. }
                | RuntimeObservation::Mutation {
                    outcome: LookupOutcome::Success { .. },
                    ..
                }
                | RuntimeObservation::Lookup {
                    kind: LookupKind::Open { .. },
                    outcome: LookupOutcome::Success { .. },
                    ..
                }
        ) {
            self.0.observe(observation)?;
        }
        Ok(())
    }

    /// Mount IDs describe namespace boundaries, rather than backing inode
    /// groups. Use an ordinal of the declared topology, never a worker
    /// kernel mount ID. Late per-file bindings are implementation details.
    pub(crate) fn mount_number(&self, path: Option<&BuildPath>, unique: bool) -> Result<u64> {
        let points = &self.0.mount_points;
        let ordinal = path.map_or_else(
            || points.len() + 2,
            |path| {
                let mount = points
                    .iter()
                    .filter(|point| path.within(point.as_bytes()))
                    .max_by_key(|point| point.as_bytes().len());
                mount.map_or(1, |mount| {
                    points
                        .iter()
                        .position(|point| point == mount)
                        .map_or(1, |index| index + 2)
                })
            },
        );
        let number = u64::try_from(ordinal)?;
        ensure!(number < (1 << 31), "logical mount number overflow");
        Ok(if unique { (1 << 32) + number } else { number })
    }

    pub(crate) fn descriptor_identity(
        &self,
        opened: u64,
    ) -> Result<Option<super::overlay::LogicalIdentity>> {
        self.0
            .overlay
            .logical_identity(self.0.overlay.descriptor(opened)?)
    }

    pub(crate) fn lookup_identity(
        &mut self,
        operand: &ObservedPath,
        kind: &LookupKind,
        entries: &BTreeMap<BuildPath, PathKind>,
    ) -> Result<Option<super::overlay::LogicalIdentity>> {
        self.0.overlay.kernel_entries(entries);
        let result = (|| {
            let NamespaceLookup::Present { object, .. } =
                self.0.overlay.resolve(operand, lookup_policy(kind)?)?
            else {
                anyhow::bail!("successful metadata lookup has no admitted inode: {operand:?}");
            };
            self.0.overlay.logical_identity(&object)
        })();
        self.0.overlay.kernel_entries(&BTreeMap::new());
        result
    }

    pub(crate) fn directory_identities(
        &mut self,
        operand: &ObservedPath,
        names: &[DirectoryEntry],
        entries: &BTreeMap<BuildPath, PathKind>,
    ) -> Result<Vec<Option<u64>>> {
        self.0.overlay.kernel_entries(entries);
        let result = (|| {
            let NamespaceLookup::Present { path, object } = self
                .0
                .overlay
                .resolve(operand, ResolutionPolicy::ordinary(true))?
            else {
                anyhow::bail!("successful directory lookup has no admitted inode");
            };
            ensure!(
                object.kind.is_directory(),
                "directory metadata for a non-directory"
            );
            if super::kernel::mounted(&path) {
                return Ok(vec![None; names.len()]);
            }
            names
                .iter()
                .map(|name| self.0.overlay.directory_inode(&path, &object, &name.name))
                .collect()
        })();
        self.0.overlay.kernel_entries(&BTreeMap::new());
        result
    }
}

/// Replay the completed prefix against the worker's own admitted root.
/// No caller discovery occurs here: the origin still has to reconcile
/// the complete receipt before it can authorize reuse or publication.
#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) fn shadowed_link_operands<'a>(
    namespace: &'a ManifestNamespace<'a>,
    private_mounts: &'a BTreeMap<BuildPath, crate::TreeManifest>,
    observations: impl IntoIterator<Item = &'a RuntimeObservation>,
    missing: impl IntoIterator<Item = &'a ObservedPath>,
) -> Result<BTreeSet<ObservedPath>> {
    let members = BTreeSet::new();
    let mut caller = AdmittedOnly;
    let mut replay = Reconciliation::new(namespace, &mut caller, private_mounts, &members)?;
    replay.replay(observations)?;
    shadowed_operands(&replay.overlay, missing)
}

#[cfg(all(
    feature = "normalized-discovery",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn shadowed_operands<'a>(
    overlay: &RuntimeOverlay<'_>,
    missing: impl IntoIterator<Item = &'a ObservedPath>,
) -> Result<BTreeSet<ObservedPath>> {
    let mut shadowed = BTreeSet::new();
    for operand in missing {
        match overlay.resolve(operand, ResolutionPolicy::ordinary(true))? {
            NamespaceLookup::Failed {
                path,
                reason: LookupFailure::Absent,
                ..
            } => {
                if overlay.entry(&path)? == PathState::PrivateAbsent {
                    shadowed.insert(operand.clone());
                }
            }
            NamespaceLookup::Failed {
                reason: LookupFailure::NotDirectory,
                ..
            } => {
                shadowed.insert(operand.clone());
            }
            other => anyhow::bail!(
                "missing live linker operand contradicts runtime prefix: {operand:?}: {other:?}"
            ),
        }
    }
    Ok(shadowed)
}

/// Identity of a complete set of independently verified absent names.
///
/// # Errors
/// The witness set cannot be encoded.
pub fn absence_identity(paths: &BTreeSet<BuildPath>) -> Result<ContentId> {
    Ok(ContentId(typed_digest(
        b"sccache-runtime-absence-v2\0",
        paths,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlobRef, TreeEntry, TreeManifest, TreeMetadata, TreePath};

    #[derive(Default)]
    struct Caller {
        nodes: BTreeMap<BuildPath, PathKind>,
        probed: BTreeSet<BuildPath>,
        materialized: BTreeSet<BuildPath>,
        enumerated: BTreeSet<BuildPath>,
        member_calls: usize,
        materialization_calls: usize,
    }

    impl CallerNamespace for Caller {
        fn discover(&mut self, path: &BuildPath) -> Result<CallerEntry> {
            self.materialization_calls += 1;
            self.materialized.insert(path.clone());
            self.member(path)
        }

        fn member(&mut self, path: &BuildPath) -> Result<CallerEntry> {
            self.member_calls += 1;
            self.probed.insert(path.clone());
            Ok(self
                .nodes
                .get(path)
                .cloned()
                .map_or(CallerEntry::Absent, CallerEntry::Present))
        }

        fn children(&mut self, path: &BuildPath) -> Result<Vec<Vec<u8>>> {
            self.enumerated.insert(path.clone());
            let prefix = [path.as_bytes(), b"/"].concat();
            Ok(self
                .nodes
                .keys()
                .filter_map(|name| {
                    let name = name.as_bytes().strip_prefix(prefix.as_slice())?;
                    (!name.contains(&b'/')).then(|| name.to_vec())
                })
                .collect())
        }
    }

    fn path(bytes: &[u8]) -> Result<BuildPath> {
        BuildPath::new(bytes.to_vec())
    }

    fn operand(bytes: &[u8]) -> Result<ObservedPath> {
        ObservedPath::new(bytes.to_vec())
    }

    fn baseline() -> Result<TreeManifest> {
        let file = TreeEntry::File {
            blob: BlobRef {
                id: ContentId::of(b"compiler"),
                size: 8,
            },
            metadata: TreeMetadata::compiler_file(0o755),
        };
        let directory = TreeEntry::Directory(TreeMetadata::COMPILER_DIRECTORY);
        let entries = [
            (b"cc".as_slice(), file.clone()),
            (b"src", directory.clone()),
            (b"lib", directory.clone()),
            (b"lib/selected", file),
            (b"tmp", directory),
        ]
        .into_iter()
        .map(|(name, entry)| Ok((TreePath::new(name.to_vec())?, entry)))
        .collect::<Result<_>>()?;
        Ok(TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries,
        })
    }

    fn receipt(mut observations: Vec<RuntimeObservation>) -> Result<RuntimeReceipt> {
        let executable = operand(b"/cc")?;
        observations.insert(
            0,
            RuntimeObservation::Executed {
                path: executable.clone(),
                image: executable.clone(),
                chain: vec![executable],
                interpreter: None,
                opened: 0,
                kernel_entries: BTreeMap::new(),
            },
        );
        Ok(RuntimeReceipt {
            incremental_guard: None,
            observations,
            private_mounts: BTreeMap::new(),
        })
    }

    fn open(path: &[u8], flags: i32, outcome: LookupOutcome) -> Result<RuntimeObservation> {
        Ok(RuntimeObservation::Lookup {
            source_access: None,
            path: operand(path)?,
            kind: LookupKind::Open {
                flags: u64::try_from(flags)?,
                resolve: 0,
                boundary: None,
                absolute_operand: false,
            },
            outcome,
            kernel_entries: BTreeMap::new(),
        })
    }

    fn opened(path: &[u8]) -> Result<LookupOutcome> {
        Ok(LookupOutcome::Success {
            resolved: Some(operand(path)?),
            link: None,
            opened: None,
        })
    }

    fn startup_probe(
        path: &[u8],
        kind: LookupKind,
        outcome: LookupOutcome,
    ) -> Result<RuntimeObservation> {
        Ok(RuntimeObservation::Lookup {
            path: operand(path)?,
            kind,
            outcome,
            source_access: Some(super::super::source_protocol::SourceAccess::Startup),
            kernel_entries: BTreeMap::new(),
        })
    }

    fn installation_receipt(virtual_locations: bool, installed: bool) -> Result<RuntimeReceipt> {
        let metadata = |follow| LookupKind::Metadata {
            flags: if follow {
                0
            } else {
                libc::AT_SYMLINK_NOFOLLOW as u64
            },
            mask: u64::MAX,
        };
        let success = LookupOutcome::Success {
            resolved: None,
            link: None,
            opened: None,
        };
        let outcome = if installed {
            success.clone()
        } else {
            LookupOutcome::Error(libc::ENOENT)
        };
        let mut observations = vec![
            RuntimeObservation::SourceStartupBegin {
                cwd: operand(b"/src")?,
            },
            startup_probe(
                b"/rust/lib/rustlib/src/rust",
                metadata(false),
                LookupOutcome::Error(libc::ENOENT),
            )?,
            startup_probe(
                b"/rust/lib/rustlib/src/rust/library/std/src/lib.rs",
                metadata(true),
                LookupOutcome::Error(libc::ENOENT),
            )?,
            startup_probe(
                b"/rust/lib/rustlib/rustc-src/rust",
                metadata(false),
                outcome.clone(),
            )?,
        ];
        if installed {
            // The bootstrap symlink can be relative; rustc resolves its
            // target from cwd for the sentinel test.
            observations.push(startup_probe(
                b"/rust/lib/rustlib/rustc-src/rust",
                LookupKind::Readlink { capacity: 256 },
                LookupOutcome::Success {
                    resolved: None,
                    opened: None,
                    link: Some(b"rustc-source".to_vec()),
                },
            )?);
            observations.push(startup_probe(
                b"/src/rustc-source/compiler/rustc/src/main.rs",
                metadata(true),
                success,
            )?);
        } else {
            observations.push(startup_probe(
                b"/rust/lib/rustlib/rustc-src/rust/compiler/rustc/src/main.rs",
                metadata(true),
                outcome,
            )?);
        }
        observations.push(RuntimeObservation::SourceStartupEnd {
            virtual_sysroot: virtual_locations.then(|| operand(b"/rust")).transpose()?,
        });
        receipt(observations)
    }

    #[test]
    fn virtual_installation_probes_do_not_discover_inputs_but_independent_accesses_do() -> Result<()>
    {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let absent = installation_receipt(true, false)?;
        let installed = installation_receipt(true, true)?;
        let mut caller = Caller::default();
        let verify = |caller: &mut Caller, receipt: &RuntimeReceipt| {
            reconcile(&ns, caller, receipt, &BTreeSet::new(), &BTreeSet::new())
        };
        let initial = verify(&mut caller, &absent)?;
        assert!(matches!(initial, Validation::Verified(_)));
        assert!(caller.probed.is_empty());
        // A different installation and different symlink target have no
        // effect on a virtual-source compilation or its retained proof.
        caller.nodes.insert(path(b"/rust")?, PathKind::Directory);
        caller
            .nodes
            .insert(path(b"/src/rustc-source")?, PathKind::Directory);
        assert_eq!(verify(&mut caller, &absent)?, initial);
        assert_eq!(verify(&mut caller, &installed)?, initial);
        assert!(caller.probed.is_empty());
        // The same lookup made by extension code after configuration must
        // establish real presence/absence, even if it is metadata-only.
        let mut independent = absent.clone();
        let sentinel = b"/rust/lib/rustlib/rustc-src/rust/compiler/rustc/src/main.rs";
        independent.observations.push(RuntimeObservation::Lookup {
            path: operand(sentinel)?,
            kind: LookupKind::Metadata {
                flags: 0,
                mask: u64::MAX,
            },
            outcome: LookupOutcome::Error(libc::ENOENT),
            source_access: None,
            kernel_entries: BTreeMap::new(),
        });
        assert_eq!(verify(&mut caller, &independent)?, Validation::Retry);
        independent.observations.pop();
        independent.observations.push(open(
            sentinel,
            libc::O_RDONLY,
            LookupOutcome::Error(libc::ENOENT),
        )?);
        assert_eq!(verify(&mut caller, &independent)?, Validation::Retry);
        // Translation enabled, incomplete startup, and ambiguous duplicate
        // sequences are not proof that the compiler can discard observations.
        assert_eq!(
            verify(&mut caller, &installation_receipt(false, false)?)?,
            Validation::Retry
        );
        let mut incomplete = absent.clone();
        incomplete.observations.pop();
        assert_eq!(verify(&mut caller, &incomplete)?, Validation::Retry);
        let mut ambiguous = absent.clone();
        let repeated = absent.observations[2..6].to_vec();
        ambiguous.observations.splice(6..6, repeated);
        assert_eq!(verify(&mut caller, &ambiguous)?, Validation::Retry);
        assert!(absent.validate_source_authority(false).is_err());
        Ok(())
    }

    #[test]
    fn search_shadowing_appears_even_when_the_original_selection_is_unchanged() -> Result<()> {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, std::collections::BTreeMap::new())?;
        let receipt = receipt(vec![
            open(
                b"/src/nested/selected",
                libc::O_RDONLY,
                LookupOutcome::Error(libc::ENOENT),
            )?,
            open(b"/lib/selected", libc::O_RDONLY, opened(b"/lib/selected")?)?,
        ])?;
        let mut caller = Caller::default();
        let Validation::Verified(initial) = reconcile(
            &ns,
            &mut caller,
            &receipt,
            &BTreeSet::new(),
            &BTreeSet::new(),
        )?
        else {
            anyhow::bail!("absent candidate must permit existing selection");
        };
        assert_eq!(caller.probed, BTreeSet::from([path(b"/src/nested")?]));
        caller.nodes.extend([
            (path(b"/src/nested")?, PathKind::Directory),
            (path(b"/src/nested/selected")?, PathKind::File),
        ]);
        assert_eq!(
            reconcile(
                &ns,
                &mut caller,
                &receipt,
                &BTreeSet::new(),
                &BTreeSet::new()
            )?,
            Validation::Retry
        );
        assert!(caller.probed.contains(&path(b"/src/nested/selected")?));
        caller.nodes.clear();
        assert_eq!(
            reconcile(
                &ns,
                &mut caller,
                &receipt,
                &BTreeSet::new(),
                &BTreeSet::new()
            )?,
            Validation::Verified(initial)
        );
        Ok(())
    }

    #[cfg(all(
        feature = "normalized-discovery",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn live_link_misses_follow_the_observed_overlay_not_the_baseline() -> Result<()> {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let mutation = |name: &[u8], kind, target| -> Result<_> {
            Ok(RuntimeObservation::Mutation {
                path: operand(name)?,
                target,
                kind,
                kernel_entries: BTreeMap::new(),
                outcome: LookupOutcome::Success {
                    resolved: None,
                    link: None,
                    opened: None,
                },
            })
        };
        let receipt = receipt(vec![
            mutation(b"/lib/selected", MutationKind::Remove, None)?,
            mutation(b"/tmp/generated", MutationKind::CreateDirectory, None)?,
            mutation(
                b"/src",
                MutationKind::Rename { flags: 0 },
                Some(operand(b"/tmp/moved")?),
            )?,
            open(
                b"/tmp/generated/object",
                libc::O_CREAT | libc::O_WRONLY,
                opened(b"/tmp/generated/object")?,
            )?,
        ])?;
        let missing = [
            b"/lib/selected".as_slice(),
            b"/tmp/generated/missing",
            b"/tmp/generated/object/child",
            b"/src/missing",
            b"/tmp/moved/missing",
            b"/lib/unadmitted",
        ]
        .into_iter()
        .map(operand)
        .collect::<Result<BTreeSet<_>>>()?;
        let shadowed = shadowed_link_operands(
            &ns,
            &receipt.private_mounts,
            &receipt.observations,
            &missing,
        )?;
        assert_eq!(
            shadowed,
            [
                b"/lib/selected".as_slice(),
                b"/tmp/generated/missing",
                b"/tmp/generated/object/child",
                b"/src/missing",
            ]
            .into_iter()
            .map(operand)
            .collect::<Result<BTreeSet<_>>>()?
        );
        Ok(())
    }

    #[test]
    fn generated_directory_is_not_an_origin_inventory() -> Result<()> {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, std::collections::BTreeMap::new())?;
        let directory = operand(b"/tmp/generated")?;
        let receipt = receipt(vec![
            RuntimeObservation::Mutation {
                path: directory.clone(),
                target: None,
                kind: MutationKind::CreateDirectory,
                kernel_entries: BTreeMap::new(),
                outcome: LookupOutcome::Success {
                    resolved: None,
                    link: None,
                    opened: None,
                },
            },
            open(
                b"/tmp/generated/object",
                libc::O_CREAT | libc::O_WRONLY,
                opened(b"/tmp/generated/object")?,
            )?,
            open(
                b"/tmp/generated/object",
                libc::O_RDONLY,
                opened(b"/tmp/generated/object")?,
            )?,
            open(
                b"/tmp/generated/absent",
                libc::O_RDONLY,
                LookupOutcome::Error(libc::ENOENT),
            )?,
            RuntimeObservation::Directory {
                path: directory,
                entries: vec![super::super::DirectoryEntry {
                    name: b"object".to_vec(),
                    kind: libc::DT_REG,
                }],
                end: false,
                cursor: DirectoryCursor {
                    task: 1,
                    descriptor: 3,
                    start: 2,
                    next: 3,
                },
                kernel_entries: BTreeMap::new(),
            },
        ])?;
        let mut caller = Caller::default();
        assert!(matches!(
            reconcile(
                &ns,
                &mut caller,
                &receipt,
                &BTreeSet::new(),
                &BTreeSet::new()
            )?,
            Validation::Verified(_)
        ));
        assert_eq!(caller.probed, BTreeSet::from([path(b"/tmp/generated")?]));
        assert!(caller.enumerated.is_empty());
        Ok(())
    }

    #[test]
    fn directory_seek_end_binds_exact_extent_without_reading_entries() -> Result<()> {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let observation = |extent| {
            receipt(vec![RuntimeObservation::DirectoryExtent {
                path: operand(b"/lib")?,
                extent,
                kernel_entries: BTreeMap::new(),
            }])
        };
        let verify = |caller: &mut Caller, extent| {
            reconcile(
                &ns,
                caller,
                &observation(extent)?,
                &BTreeSet::new(),
                &BTreeSet::new(),
            )
        };
        let mut caller = Caller::default();
        assert!(matches!(verify(&mut caller, 3)?, Validation::Verified(_)));
        assert!(caller.enumerated.contains(&path(b"/lib")?));
        assert!(verify(&mut Caller::default(), 4).is_err());
        let mut caller = Caller::default();
        caller.nodes.insert(path(b"/lib/new")?, PathKind::File);
        assert_eq!(verify(&mut caller, 3)?, Validation::Retry);
        assert!(!caller.probed.contains(&path(b"/lib/new/child")?));
        assert!(!caller.materialized.contains(&path(b"/lib/new")?));
        Ok(())
    }

    #[test]
    fn enumeration_extends_only_immediate_caller_membership() -> Result<()> {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, std::collections::BTreeMap::new())?;
        let receipt = receipt(vec![RuntimeObservation::Directory {
            path: operand(b"/src")?,
            entries: vec![],
            end: true,
            cursor: DirectoryCursor {
                task: 1,
                descriptor: 3,
                start: 2,
                next: 2,
            },
            kernel_entries: BTreeMap::new(),
        }])?;
        let mut caller = Caller::default();
        caller.nodes.extend([
            (path(b"/src/new")?, PathKind::Directory),
            (path(b"/src/new/file")?, PathKind::File),
            (path(b"/lib/unrelated")?, PathKind::File),
        ]);
        assert_eq!(
            reconcile(
                &ns,
                &mut caller,
                &receipt,
                &BTreeSet::new(),
                &BTreeSet::new()
            )?,
            Validation::Retry
        );
        assert_eq!(caller.probed, BTreeSet::from([path(b"/src/new")?]));
        assert_eq!(caller.enumerated, BTreeSet::from([path(b"/src")?]));
        Ok(())
    }
    #[test]
    fn private_seed_is_verified_without_consulting_or_extending_caller_inputs() -> Result<()> {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let mut receipt = receipt(vec![
            open(
                b"/tmp/worker/seed",
                libc::O_RDONLY,
                opened(b"/tmp/worker/seed")?,
            )?,
            open(
                b"/tmp/worker/missing",
                libc::O_RDONLY,
                LookupOutcome::Error(libc::ENOENT),
            )?,
        ])?;
        let point = path(b"/tmp/worker")?;
        let seed = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([(
                TreePath::new(b"seed".to_vec())?,
                TreeEntry::File {
                    blob: BlobRef {
                        id: ContentId::of(b"worker-local"),
                        size: 12,
                    },
                    metadata: TreeMetadata::compiler_file(0o644),
                },
            )]),
        };
        receipt.private_mounts.insert(point.clone(), seed);
        let mut caller = Caller::default();
        caller
            .nodes
            .insert(path(b"/tmp/worker/missing")?, PathKind::File);
        assert!(
            reconcile(
                &ns,
                &mut caller,
                &receipt,
                &BTreeSet::new(),
                &BTreeSet::new()
            )
            .is_err()
        );
        assert!(matches!(
            reconcile(
                &ns,
                &mut caller,
                &receipt,
                &BTreeSet::from([point]),
                &BTreeSet::new()
            )?,
            Validation::Verified(_)
        ));
        assert!(caller.probed.is_empty());
        Ok(())
    }
    #[test]
    fn only_a_missing_final_name_can_be_created_even_through_symlinks() -> Result<()> {
        let mut manifest = baseline()?;
        manifest.entries.insert(
            TreePath::new(b"src/link".to_vec())?,
            TreeEntry::Symlink {
                target: b"target".to_vec(),
                modified: crate::TreeTimestamp::COMPILER,
            },
        );
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let mut caller = Caller::default();
        let create = libc::O_CREAT | libc::O_WRONLY;
        let successful = receipt(vec![
            open(b"/src/link", create, opened(b"/src/target")?)?,
            open(b"/src/target", libc::O_RDONLY, opened(b"/src/target")?)?,
        ])?;
        assert!(matches!(
            reconcile(
                &ns,
                &mut caller,
                &successful,
                &BTreeSet::new(),
                &BTreeSet::new()
            )?,
            Validation::Verified(_)
        ));

        // A missing ancestor sharing the destination's basename must
        // not be treated as the final component of a successful mkdir.
        let invalid = receipt(vec![RuntimeObservation::Mutation {
            path: operand(b"/src/target/target")?,
            target: None,
            kind: MutationKind::CreateDirectory,
            kernel_entries: BTreeMap::new(),
            outcome: LookupOutcome::Success {
                resolved: None,
                link: None,
                opened: None,
            },
        }])?;
        assert!(
            reconcile(
                &ns,
                &mut caller,
                &invalid,
                &BTreeSet::new(),
                &BTreeSet::new()
            )
            .is_err()
        );
        let invalid = receipt(vec![open(
            b"/src/target/target",
            create,
            opened(b"/src/target")?,
        )?])?;
        assert!(
            reconcile(
                &ns,
                &mut caller,
                &invalid,
                &BTreeSet::new(),
                &BTreeSet::new()
            )
            .is_err()
        );
        Ok(())
    }
    #[test]
    fn caller_evidence_promotes_membership_once_and_retains_later_absence_witnesses() -> Result<()>
    {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let file = path(b"/src/member")?;
        let missing = path(b"/src/missing")?;
        let mut caller = Caller::default();
        caller.nodes.insert(file.clone(), PathKind::File);
        let private = BTreeMap::new();
        let members = BTreeSet::new();
        let mut replay = Reconciliation::new(&ns, &mut caller, &private, &members)?;
        for level in [
            DiscoveryLevel::Member,
            DiscoveryLevel::Member,
            DiscoveryLevel::Complete,
            DiscoveryLevel::Complete,
            DiscoveryLevel::Member,
        ] {
            assert_eq!(
                replay.discover(&file, level, false)?,
                CallerEntry::Present(PathKind::File)
            );
        }
        // The first missing name is a creation precondition; a later
        // ordinary lookup of the same name must still key the absence.
        assert_eq!(
            replay.discover(&missing, DiscoveryLevel::Member, false)?,
            CallerEntry::Absent
        );
        assert_eq!(replay.absence, BTreeSet::new());
        assert_eq!(
            replay.discover(&missing, DiscoveryLevel::Member, true)?,
            CallerEntry::Absent
        );
        assert_eq!(replay.absence, BTreeSet::from([missing]));
        drop(replay);
        assert_eq!(caller.materialization_calls, 1);
        assert_eq!(caller.member_calls, 3);
        assert_eq!(caller.materialized, BTreeSet::from([file]));
        Ok(())
    }

    #[test]
    fn enumeration_is_not_a_file_content_dependency_until_lookup() -> Result<()> {
        let mut manifest = baseline()?;
        let member = path(b"/src/member")?;
        manifest.entries.insert(
            TreePath::new(b"src/member".to_vec())?,
            TreeEntry::File {
                blob: BlobRef {
                    id: ContentId::of(b""),
                    size: 0,
                },
                metadata: TreeMetadata::MEMBERSHIP_FILE,
            },
        );
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let mut caller = Caller::default();
        caller.nodes.insert(member.clone(), PathKind::File);
        let members = BTreeSet::from([member.clone()]);
        let enumeration = RuntimeObservation::Directory {
            path: operand(b"/src")?,
            entries: vec![super::super::DirectoryEntry {
                name: b"member".to_vec(),
                kind: libc::DT_REG,
            }],
            end: false,
            cursor: DirectoryCursor {
                task: 1,
                descriptor: 3,
                start: 2,
                next: 3,
            },
            kernel_entries: BTreeMap::new(),
        };
        let read = receipt(vec![enumeration.clone()])?;
        assert!(matches!(
            reconcile(&ns, &mut caller, &read, &BTreeSet::new(), &members)?,
            Validation::Verified(_)
        ));
        assert!(caller.probed.is_empty());
        // Even a failed open of the provisional marker must force a
        // new attempt with real contents; it cannot certify failure.
        let read = receipt(vec![
            enumeration,
            open(
                b"/src/member",
                libc::O_RDONLY,
                LookupOutcome::Error(libc::EACCES),
            )?,
        ])?;
        assert_eq!(
            reconcile(&ns, &mut caller, &read, &BTreeSet::new(), &members)?,
            Validation::Retry
        );
        assert_eq!(caller.probed, BTreeSet::from([member]));
        Ok(())
    }

    #[test]
    fn creation_names_are_rechecked_but_not_salted_into_action_identity() -> Result<()> {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let mut caller = Caller::default();
        let create = |name| {
            receipt(vec![open(
                name,
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                opened(name)?,
            )?])
        };
        let first = create(b"/tmp/generated-a")?;
        let second = create(b"/tmp/generated-b")?;
        let verify = |caller: &mut Caller, receipt: &RuntimeReceipt| {
            reconcile(&ns, caller, receipt, &BTreeSet::new(), &BTreeSet::new())
        };
        assert_eq!(verify(&mut caller, &first)?, verify(&mut caller, &second)?);
        assert_eq!(
            caller.probed,
            BTreeSet::from([path(b"/tmp/generated-a")?, path(b"/tmp/generated-b")?])
        );
        let explicit = receipt(vec![
            open(
                b"/tmp/generated-a",
                libc::O_RDONLY,
                LookupOutcome::Error(libc::ENOENT),
            )?,
            open(
                b"/tmp/generated-a",
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                opened(b"/tmp/generated-a")?,
            )?,
        ])?;
        assert_ne!(
            verify(&mut caller, &first)?,
            verify(&mut caller, &explicit)?
        );
        caller
            .nodes
            .insert(path(b"/tmp/generated-a")?, PathKind::File);
        assert_eq!(verify(&mut caller, &first)?, Validation::Retry);
        Ok(())
    }
    #[test]
    fn failed_allocations_preserve_required_source_and_parent_absence() -> Result<()> {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let verify = |observation| {
            reconcile(
                &ns,
                &mut Caller::default(),
                &receipt(vec![observation])?,
                &BTreeSet::new(),
                &BTreeSet::new(),
            )
        };
        let open_output = |name| {
            open(
                name,
                libc::O_CREAT | libc::O_WRONLY,
                LookupOutcome::Error(libc::EACCES),
            )
        };
        assert_eq!(
            verify(open_output(b"/src/output-a")?)?,
            verify(open_output(b"/src/output-b")?)?,
        );
        let mutate = |source, target, kind, errno| -> Result<_> {
            Ok(RuntimeObservation::Mutation {
                path: operand(source)?,
                target: Some(operand(target)?),
                kind,
                outcome: LookupOutcome::Error(errno),
                kernel_entries: BTreeMap::new(),
            })
        };
        let link = |source, target| {
            mutate(
                source,
                target,
                MutationKind::Hardlink { flags: 0 },
                libc::ENOENT,
            )
        };
        assert_ne!(
            verify(link(b"/lib/selected", b"/src/missing-a/output")?)?,
            verify(link(b"/lib/selected", b"/src/missing-b/output")?)?,
        );
        assert_ne!(
            verify(link(b"/lib/missing-a", b"/src/output")?)?,
            verify(link(b"/lib/missing-b", b"/src/output")?)?,
        );
        let exchange = |target| {
            mutate(
                b"/lib/selected",
                target,
                MutationKind::Rename {
                    flags: u64::from(libc::RENAME_EXCHANGE),
                },
                libc::ENOENT,
            )
        };
        assert_ne!(
            verify(exchange(b"/src/missing-a")?)?,
            verify(exchange(b"/src/missing-b")?)?,
        );
        Ok(())
    }

    #[test]
    fn failed_cross_mount_allocation_rechecks_destination_without_keying_its_name() -> Result<()> {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let point = path(b"/tmp/worker")?;
        let seed = TreeManifest {
            root: TreeMetadata::COMPILER_DIRECTORY,
            entries: BTreeMap::from([(
                TreePath::new(b"seed".to_vec())?,
                TreeEntry::File {
                    blob: BlobRef {
                        id: ContentId::of(b"saved"),
                        size: 5,
                    },
                    metadata: TreeMetadata::compiler_file(0o644),
                },
            )]),
        };
        let build = |name: &[u8], explicit_probe: bool| -> Result<RuntimeReceipt> {
            let mut observations = Vec::new();
            if explicit_probe {
                observations.push(open(
                    name,
                    libc::O_RDONLY,
                    LookupOutcome::Error(libc::ENOENT),
                )?);
            }
            observations.extend([
                RuntimeObservation::Mutation {
                    path: operand(b"/tmp/worker/seed")?,
                    target: Some(operand(name)?),
                    kind: MutationKind::Hardlink { flags: 0 },
                    outcome: LookupOutcome::Error(libc::EXDEV),
                    kernel_entries: BTreeMap::new(),
                },
                open(
                    b"/tmp/worker/seed",
                    libc::O_RDONLY,
                    opened(b"/tmp/worker/seed")?,
                )?,
                open(
                    name,
                    libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                    opened(name)?,
                )?,
            ]);
            let mut receipt = receipt(observations)?;
            receipt.private_mounts.insert(point.clone(), seed.clone());
            Ok(receipt)
        };
        let verify = |caller: &mut Caller, receipt: &RuntimeReceipt| {
            reconcile(
                &ns,
                caller,
                receipt,
                &BTreeSet::from([point.clone()]),
                &BTreeSet::new(),
            )
        };
        let first = build(b"/src/generated-a", false)?;
        let second = build(b"/src/generated-b", false)?;
        let explicit = build(b"/src/generated-a", true)?;
        let mut caller = Caller::default();
        assert_eq!(verify(&mut caller, &first)?, verify(&mut caller, &second)?);
        assert_ne!(
            verify(&mut caller, &first)?,
            verify(&mut caller, &explicit)?
        );
        assert_eq!(
            caller.probed,
            BTreeSet::from([path(b"/src/generated-a")?, path(b"/src/generated-b")?])
        );
        caller
            .nodes
            .insert(path(b"/src/generated-a")?, PathKind::File);
        assert_eq!(verify(&mut caller, &first)?, Validation::Retry);
        Ok(())
    }

    #[test]
    fn rename_creation_preconditions_do_not_bind_generated_destination_names() -> Result<()> {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let make = |name: &[u8]| {
            receipt(vec![
                open(
                    b"/tmp/generated",
                    libc::O_CREAT | libc::O_WRONLY,
                    opened(b"/tmp/generated")?,
                )?,
                RuntimeObservation::Mutation {
                    path: operand(b"/tmp/generated")?,
                    target: Some(operand(name)?),
                    kind: MutationKind::Rename { flags: 0 },
                    outcome: LookupOutcome::Success {
                        resolved: None,
                        link: None,
                        opened: None,
                    },
                    kernel_entries: BTreeMap::new(),
                },
                open(name, libc::O_RDONLY, opened(name)?)?,
            ])
        };
        let verify = |caller: &mut Caller, receipt: &RuntimeReceipt| {
            reconcile(&ns, caller, receipt, &BTreeSet::new(), &BTreeSet::new())
        };
        let mut caller = Caller::default();
        let first = make(b"/tmp/renamed-a")?;
        let second = make(b"/tmp/renamed-b")?;
        assert_eq!(verify(&mut caller, &first)?, verify(&mut caller, &second)?);
        caller
            .nodes
            .insert(path(b"/tmp/renamed-b")?, PathKind::File);
        assert_eq!(verify(&mut caller, &second)?, Validation::Retry);
        Ok(())
    }

    #[test]
    fn missing_search_names_do_not_import_counterfactual_contents() -> Result<()> {
        let mut manifest = baseline()?;
        let first = path(b"/src/first")?;
        let second = path(b"/src/second")?;
        let mut caller = Caller::default();
        for path in [&first, &second] {
            caller.nodes.insert(path.clone(), PathKind::File);
        }
        let missing = receipt(vec![
            open(
                first.as_bytes(),
                libc::O_RDONLY,
                LookupOutcome::Error(libc::ENOENT),
            )?,
            open(
                second.as_bytes(),
                libc::O_RDONLY,
                LookupOutcome::Error(libc::ENOENT),
            )?,
        ])?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        assert_eq!(
            reconcile(
                &ns,
                &mut caller,
                &missing,
                &BTreeSet::new(),
                &BTreeSet::new()
            )?,
            Validation::Retry
        );
        assert!(caller.materialized.is_empty());
        assert_eq!(
            caller.probed,
            BTreeSet::from([first.clone(), second.clone()])
        );
        // Once both candidate names are visible, the actual compiler
        // selects the earlier one. Only that regular file is promoted.
        for path in [&first, &second] {
            manifest.entries.insert(
                TreePath::new(path.as_bytes()[1..].to_vec())?,
                TreeEntry::File {
                    blob: BlobRef {
                        id: ContentId::of(b""),
                        size: 0,
                    },
                    metadata: TreeMetadata::MEMBERSHIP_FILE,
                },
            );
        }
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let selected = receipt(vec![open(
            first.as_bytes(),
            libc::O_RDONLY,
            opened(first.as_bytes())?,
        )?])?;
        assert_eq!(
            reconcile(
                &ns,
                &mut caller,
                &selected,
                &BTreeSet::new(),
                &BTreeSet::from([first.clone(), second])
            )?,
            Validation::Retry
        );
        assert_eq!(caller.materialized, BTreeSet::from([first]));
        Ok(())
    }

    #[test]
    fn executable_aliases_cannot_claim_an_unexecuted_inode() -> Result<()> {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let mut caller = Caller::default();
        let executable_link = |opened, target: &[u8]| -> Result<RuntimeObservation> {
            Ok(RuntimeObservation::Lookup {
                source_access: None,
                path: operand(b"/proc/123/exe")?,
                kind: LookupKind::Readlink { capacity: 64 },
                outcome: LookupOutcome::Success {
                    resolved: None,
                    link: Some(target.to_vec()),
                    opened: None,
                },
                kernel_entries: BTreeMap::from([
                    (path(b"/proc/123")?, PathKind::Directory),
                    (
                        path(b"/proc/123/exe")?,
                        PathKind::DescriptorLink {
                            target: target.to_vec(),
                            opened,
                        },
                    ),
                ]),
            })
        };
        let open_unexecuted = open(
            b"/lib/selected",
            libc::O_PATH,
            LookupOutcome::Success {
                resolved: Some(operand(b"/lib/selected")?),
                link: None,
                opened: Some(1),
            },
        )?;
        let verify = |caller: &mut Caller, receipt: &RuntimeReceipt| {
            reconcile(&ns, caller, receipt, &BTreeSet::new(), &BTreeSet::new())
        };
        let valid = receipt(vec![open_unexecuted.clone(), executable_link(0, b"/cc")?])?;
        assert!(matches!(
            verify(&mut caller, &valid)?,
            Validation::Verified(_)
        ));
        let wrong_alias = receipt(vec![open_unexecuted, executable_link(1, b"/lib/selected")?])?;
        assert!(verify(&mut caller, &wrong_alias).is_err());
        let mut wrong_image = valid;
        let RuntimeObservation::Executed { image, .. } = &mut wrong_image.observations[0] else {
            anyhow::bail!("missing execution observation");
        };
        *image = operand(b"/lib/selected")?;
        assert!(verify(&mut caller, &wrong_image).is_err());
        Ok(())
    }

    #[test]
    fn failed_exec_resolves_the_missing_interpreter_not_the_existing_script() -> Result<()> {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let mut caller = Caller::default();
        let exec = |chain| {
            receipt(vec![RuntimeObservation::Lookup {
                source_access: None,
                path: operand(b"/cc")?,
                kind: LookupKind::Execute {
                    flags: 0,
                    by_descriptor: false,
                    missing_interpreters: chain,
                    inaccessible_script: false,
                },
                outcome: LookupOutcome::Error(libc::ENOENT),
                kernel_entries: BTreeMap::new(),
            }])
        };
        let chain = vec![operand(b"/lib/selected")?, operand(b"/lib/loader")?];
        let failed = exec(chain)?;
        let verify = |caller: &mut Caller, receipt: &RuntimeReceipt| {
            reconcile(&ns, caller, receipt, &BTreeSet::new(), &BTreeSet::new())
        };
        assert!(verify(&mut caller, &exec(Vec::new())?).is_err());
        assert!(matches!(
            verify(&mut caller, &failed)?,
            Validation::Verified(_)
        ));
        assert_eq!(caller.probed, BTreeSet::from([path(b"/lib/loader")?]));
        caller.nodes.insert(path(b"/lib/loader")?, PathKind::File);
        assert_eq!(verify(&mut caller, &failed)?, Validation::Retry);
        assert!(caller.materialized.is_empty());
        Ok(())
    }

    #[test]
    fn complete_directory_stream_checks_membership_and_independent_descriptors() -> Result<()> {
        let mut manifest = baseline()?;
        let file = manifest
            .entries
            .get(&TreePath::new(b"cc".to_vec())?)
            .context("fixture file")?
            .clone();
        for name in [b"src/a".as_slice(), b"src/b"] {
            manifest
                .entries
                .insert(TreePath::new(name.to_vec())?, file.clone());
        }
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let page = |descriptor, start, next, names: &[&[u8]]| -> Result<RuntimeObservation> {
            Ok(RuntimeObservation::Directory {
                path: operand(b"/src")?,
                entries: names
                    .iter()
                    .map(|name| DirectoryEntry {
                        name: name.to_vec(),
                        kind: if matches!(*name, b"." | b"..") {
                            libc::DT_DIR
                        } else {
                            libc::DT_REG
                        },
                    })
                    .collect(),
                end: names.is_empty(),
                cursor: DirectoryCursor {
                    task: 1,
                    descriptor,
                    start,
                    next,
                },
                kernel_entries: BTreeMap::new(),
            })
        };
        let verify = |observations| -> Result<Validation> {
            reconcile(
                &ns,
                &mut Caller::default(),
                &receipt(observations)?,
                &BTreeSet::new(),
                &BTreeSet::new(),
            )
        };
        assert!(matches!(
            verify(vec![
                page(3, 0, 3, &[b".", b"..", b"a"])?,
                page(4, 3, 4, &[b"b"])?,
                page(3, 3, 4, &[b"b"])?,
                page(3, 4, 4, &[])?,
            ])?,
            Validation::Verified(_)
        ));
        assert!(
            verify(vec![
                page(3, 0, 3, &[b".", b"..", b"a"])?,
                page(3, 3, 3, &[])?
            ])
            .is_err()
        );
        assert!(
            verify(vec![
                page(3, 0, 3, &[b".", b"..", b"a"])?,
                page(3, 3, 4, &[b"a"])?,
                page(3, 4, 4, &[])?
            ])
            .is_err()
        );
        // A stream beginning at an independently seeked offset is not a
        // complete directory inventory.
        assert!(matches!(
            verify(vec![page(3, 3, 4, &[b"b"])?, page(3, 4, 4, &[])?])?,
            Validation::Verified(_)
        ));
        Ok(())
    }
}
