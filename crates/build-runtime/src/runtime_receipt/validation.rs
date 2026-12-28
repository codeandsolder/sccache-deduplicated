//! Logical inode topology for declared execution. No caller discovery or historical replay.

use super::{
    DirectoryEntry, LookupKind, LookupOutcome, MutationKind, ObservedPath, RuntimeObservation,
    namespace::{
        Boundary, LookupFailure, ManifestNamespace, NamespaceEntry, NamespaceLookup,
        ResolutionPolicy, child,
    },
    overlay::{PathKind, PathState, RuntimeNode, RuntimeOverlay},
};
use crate::BuildPath;
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

/// The actual worker namespace, including files created by the running process.
struct LiveTopology {
    overlay: RuntimeOverlay<'static>,
    mount_points: BTreeSet<BuildPath>,
    executed_images: Vec<RuntimeNode>,
}

impl LiveTopology {
    fn lookup(
        &self,
        path: &ObservedPath,
        policy: ResolutionPolicy<'_>,
    ) -> Result<NamespaceLookup<RuntimeNode>> {
        self.overlay.resolve(path, policy)
    }

    fn present(&self, path: &ObservedPath, follow_final: bool) -> Result<(BuildPath, RuntimeNode)> {
        let NamespaceLookup::Present { path, object } =
            self.lookup(path, ResolutionPolicy::ordinary(follow_final))?
        else {
            anyhow::bail!("successful observation has no runtime inode: {path:?}");
        };
        Ok((path, object))
    }

    fn absent_destination(&self, path: &ObservedPath) -> Result<BuildPath> {
        let NamespaceLookup::Failed {
            path: missing,
            reason: LookupFailure::Absent,
            ..
        } = self.lookup(path, ResolutionPolicy::ordinary(false))?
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

    fn lookup_observation(
        &mut self,
        path: &ObservedPath,
        kind: &LookupKind,
        outcome: &LookupOutcome,
    ) -> Result<()> {
        let mut policy = lookup_policy(kind)?;
        if matches!(kind, LookupKind::Open { resolve, .. } if resolve & libc::RESOLVE_NO_XDEV != 0)
        {
            policy.mount_points = Some(&self.mount_points);
        }
        let observed = self.lookup(path, policy)?;
        let LookupOutcome::Success {
            resolved,
            link,
            opened,
        } = outcome
        else {
            return Ok(());
        };
        let node = match observed {
            NamespaceLookup::Present {
                path: canonical,
                object,
            } => {
                validate_success(
                    path,
                    &canonical,
                    &object,
                    kind,
                    resolved.as_ref(),
                    link.as_deref(),
                )?;
                if matches!(kind, LookupKind::Open { flags, .. } if flags & libc::O_TMPFILE as u64 == libc::O_TMPFILE as u64)
                {
                    // An allocation whose descriptor was already closed
                    // cannot participate in any later descriptor operation.
                    if opened.is_some() {
                        self.overlay.unnamed_file(Some(canonical))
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
            NamespaceLookup::Failed { .. } => {
                anyhow::bail!("successful runtime lookup contradicts admitted topology: {path:?}")
            }
        };
        if let Some(opened) = opened {
            self.overlay.remember_descriptor(*opened, node)?;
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
        if matches!(outcome, LookupOutcome::Error(_)) {
            return Ok(());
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
                let destination = match self.lookup(target, ResolutionPolicy::ordinary(false))? {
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
            RuntimeObservation::AnonymousFile { opened } => {
                let node = self.overlay.unnamed_file(None);
                self.overlay.remember_descriptor(*opened, node)
            }
            RuntimeObservation::Lookup {
                path,
                kind,
                outcome,
                kernel_entries,
            } => {
                self.install_kernel_entries(kernel_entries)?;
                let result = self.lookup_observation(path, kind, outcome);
                self.overlay.kernel_entries(&BTreeMap::new());
                result
            }
            RuntimeObservation::Directory { .. } | RuntimeObservation::DirectoryExtent { .. } => {
                Ok(())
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

pub fn mutation_follows(kind: &MutationKind) -> bool {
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

pub fn lookup_policy(kind: &LookupKind) -> Result<ResolutionPolicy<'_>> {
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

fn validate_success(
    operand: &ObservedPath,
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
        let expected = node.resolved_spelling(path);
        ensure!(
            resolved.as_bytes() == expected,
            "descriptor resolved to another inode spelling: operand=\"{}\", canonical=\"{}\", expected=\"{}\", actual=\"{}\", kind={kind:?}",
            operand.as_bytes().escape_ascii(),
            path.as_bytes().escape_ascii(),
            expected.escape_ascii(),
            resolved.as_bytes().escape_ascii(),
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

/// Maintain logical inode identities for one running compiler.
pub struct LiveReplay(LiveTopology);

impl LiveReplay {
    pub fn new(
        namespace: &ManifestNamespace<'_>,
        private_mounts: BTreeMap<BuildPath, crate::TreeManifest>,
    ) -> Result<Self> {
        Ok(Self(LiveTopology {
            overlay: RuntimeOverlay::owned(namespace.clone().into_owned(), private_mounts)?,
            mount_points: namespace.mount_points().clone(),
            executed_images: Vec::new(),
        }))
    }

    pub fn record(&mut self, observation: &RuntimeObservation) -> Result<()> {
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
    pub fn mount_number(&self, path: Option<&BuildPath>, unique: bool) -> Result<u64> {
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

    pub fn descriptor_identity(
        &self,
        opened: u64,
    ) -> Result<Option<super::overlay::LogicalIdentity>> {
        self.0
            .overlay
            .logical_identity(self.0.overlay.descriptor(opened)?)
    }

    pub fn lookup_identity(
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

    pub fn directory_identities(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BlobRef, ContentId, TreeEntry, TreeManifest, TreeMetadata, TreePath,
        runtime_receipt::RuntimeReceipt,
    };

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
            observations,
            private_mounts: BTreeMap::new(),
        })
    }

    fn open(path: &[u8], flags: i32, outcome: LookupOutcome) -> Result<RuntimeObservation> {
        Ok(RuntimeObservation::Lookup {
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

    #[test]
    fn descriptor_spelling_errors_retain_escaped_operand_and_both_names() -> Result<()> {
        let mut manifest = baseline()?;
        let alias = b"/lib/zali\xffas";
        manifest.entries.insert(
            TreePath::new(alias[1..].to_vec())?,
            TreeEntry::Hardlink(TreePath::new(b"lib/selected".to_vec())?),
        );
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let mut live = LiveReplay::new(&ns, BTreeMap::new())?;
        let (_, selected) = live.0.present(&operand(b"/lib/selected")?, true)?;
        let (_, linked) = live.0.present(&operand(alias)?, true)?;
        let (_, separate) = live.0.present(&operand(b"/cc")?, true)?;
        assert!(selected.same_inode(&linked));
        assert!(!selected.same_inode(&separate));

        for (requested, actual) in [
            (b"/lib/./selected".as_slice(), b"/lib/selected".as_slice()),
            (alias.as_slice(), alias.as_slice()),
        ] {
            live.record(&open(requested, libc::O_RDONLY, opened(actual)?)?)?;
        }

        for (requested, actual, canonical) in [
            (
                b"/lib/./selected".as_slice(),
                b"/cc".as_slice(),
                b"/lib/selected".as_slice(),
            ),
            (
                b"/lib/./selected".as_slice(),
                alias.as_slice(),
                b"/lib/selected".as_slice(),
            ),
            (
                alias.as_slice(),
                b"/lib/selected".as_slice(),
                alias.as_slice(),
            ),
        ] {
            let error = live
                .record(&open(requested, libc::O_RDONLY, opened(actual)?)?)
                .err()
                .context("unexpected descriptor spelling accepted")?
                .to_string();
            assert!(error.contains("descriptor resolved to another inode spelling"));
            assert!(error.contains(&format!("operand=\"{}\"", requested.escape_ascii())));
            assert!(error.contains(&format!("canonical=\"{}\"", canonical.escape_ascii())));
            assert!(error.contains(&format!("expected=\"{}\"", canonical.escape_ascii())));
            assert!(error.contains(&format!("actual=\"{}\"", actual.escape_ascii())));
            assert!(error.contains("kind=Open"));
        }
        Ok(())
    }

    #[test]
    fn descriptor_spelling_errors_distinguish_procfs_name_from_referent() -> Result<()> {
        let manifest = baseline()?;
        let ns = ManifestNamespace::new(&manifest, BTreeMap::new())?;
        let mut live = LiveReplay::new(&ns, BTreeMap::new())?;
        live.record(&open(
            b"/lib/selected",
            libc::O_RDONLY,
            LookupOutcome::Success {
                resolved: Some(operand(b"/lib/selected")?),
                link: None,
                opened: Some(1),
            },
        )?)?;

        let descriptor = b"/proc/42/fd/7";
        let target = b"/lib/selected";
        let kernel_entries = BTreeMap::from([
            (BuildPath::new(b"/proc/42".to_vec())?, PathKind::Directory),
            (
                BuildPath::new(b"/proc/42/fd".to_vec())?,
                PathKind::Directory,
            ),
            (
                BuildPath::new(descriptor.to_vec())?,
                PathKind::DescriptorLink {
                    target: target.to_vec(),
                    opened: 1,
                },
            ),
        ]);
        let lookup = |resolved: &[u8]| -> Result<RuntimeObservation> {
            Ok(RuntimeObservation::Lookup {
                path: operand(descriptor)?,
                kind: LookupKind::Open {
                    flags: u64::try_from(libc::O_RDONLY)?,
                    resolve: 0,
                    boundary: None,
                    absolute_operand: true,
                },
                outcome: opened(resolved)?,
                kernel_entries: kernel_entries.clone(),
            })
        };
        live.record(&lookup(target)?)?;
        let error = live
            .record(&lookup(b"/cc")?)
            .err()
            .context("unexpected descriptor spelling accepted")?
            .to_string();
        assert!(error.contains("operand=\"/proc/42/fd/7\""));
        assert!(error.contains("canonical=\"/proc/42/fd/7\""));
        assert!(error.contains("expected=\"/lib/selected\""));
        assert!(error.contains("actual=\"/cc\""));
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
        let create = libc::O_CREAT | libc::O_WRONLY;
        let successful = receipt(vec![
            open(b"/src/link", create, opened(b"/src/target")?)?,
            open(b"/src/target", libc::O_RDONLY, opened(b"/src/target")?)?,
        ])?;
        let verify = |receipt: &RuntimeReceipt| -> Result<()> {
            let mut live = LiveReplay::new(&ns, receipt.private_mounts.clone())?;
            for event in &receipt.observations {
                live.record(event)?;
            }
            Ok(())
        };
        verify(&successful)?;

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
        assert!(verify(&invalid).is_err());
        let invalid = receipt(vec![open(
            b"/src/target/target",
            create,
            opened(b"/src/target")?,
        )?])?;
        assert!(verify(&invalid).is_err());
        Ok(())
    }
}
