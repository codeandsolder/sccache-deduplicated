//! Combine compiler-selected binary dependency roles with the exact captured
//! final-link graph. Derive from exact prepared originals, never frontend inputs.
use super::{
    BlobRef, ContentId, IntermediateReference, NativePreparation, PreparedTree, Ticket, TreeEntry,
    TreeManifest, TreePath, link_inputs,
};
use crate::build_runtime::{
    OwnerProjection, ReferenceBlobProvider, ReferenceReplacement, wire::MAX_SOURCE_BATCH,
};
use crate::build_runtime::{provenance::ArchiveInputProjection, wire::RuntimeSeed};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
pub(super) struct ArchiveRoles {
    enabled: bool,
    selected: BTreeSet<TreePath>,
    independent: BTreeSet<TreePath>,
}

impl ArchiveRoles {
    #[cfg(test)]
    pub(super) const fn new(enabled: bool) -> Self {
        Self {
            enabled,
            selected: BTreeSet::new(),
            independent: BTreeSet::new(),
        }
    }

    pub(super) const fn enabled(&self) -> bool {
        self.enabled
    }

    pub(super) fn observe(
        &mut self,
        trees: &[PreparedTree],
        archive_projection: Option<&BTreeSet<TreePath>>,
    ) {
        if !self.enabled {
            return;
        }
        let Some(archives) = archive_projection else {
            self.enabled = false;
            return;
        };
        let mut archives = archives.clone();
        if let Some(tree) = trees.get(1) {
            exclude_partial_inode_groups(tree.manifest(), &mut archives);
        }
        self.selected.extend(archives.iter().cloned());
        for (index, tree) in trees.iter().enumerate() {
            for (path, entry) in &tree.manifest().entries {
                // The data tree, not the toolchain layer, owns the proof.
                if matches!(entry, TreeEntry::File { .. } | TreeEntry::Hardlink(_))
                    && (index != 1 || !archives.contains(path))
                {
                    self.independent.insert(path.clone());
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn selected(
        &self,
        compiler: &BTreeSet<TreePath>,
        inputs: &[PreparedTree],
    ) -> BTreeSet<TreePath> {
        let others = inputs
            .iter()
            .enumerate()
            .filter_map(|(index, tree)| (index != 1).then_some(tree))
            .collect::<Vec<_>>();
        self.selected_from(compiler, &inputs[1], &others)
    }

    fn selected_from(
        &self,
        compiler: &BTreeSet<TreePath>,
        source: &PreparedTree,
        others: &[&PreparedTree],
    ) -> BTreeSet<TreePath> {
        if !self.enabled {
            return BTreeSet::new();
        }
        let selected = self
            .selected
            .intersection(compiler)
            .filter(|path| !self.independent.contains(*path))
            .cloned()
            .collect();
        eligible_source_paths(source, &selected, others)
    }
}

/// Never split an inode class when moving or rewriting selected files.
/// Paths not present in this particular tree are left to their own tree.
fn exclude_partial_inode_groups(manifest: &TreeManifest, selected: &mut BTreeSet<TreePath>) {
    let mut blocked = BTreeSet::new();
    for (path, entry) in &manifest.entries {
        if let TreeEntry::Hardlink(target) = entry
            && (!selected.contains(path) || !selected.contains(target))
        {
            blocked.insert(target.clone());
        }
    }
    selected.retain(|path| !blocked.contains(path) && !matches!(manifest.entries.get(path), Some(TreeEntry::Hardlink(target)) if blocked.contains(target)));
}

/// Only source-owned regular inode classes may be independently refined.
/// A second placement or an independently captured hardlink wins over the
/// frontend role, even when the file's contents happen to be identical.
pub(super) fn eligible_source_paths(
    source: &PreparedTree,
    requested: &BTreeSet<TreePath>,
    others: &[&PreparedTree],
) -> BTreeSet<TreePath> {
    let other_inodes = others
        .iter()
        .flat_map(|tree| tree.hardlink_sources().values())
        .map(|version| version.inode_identity())
        .collect::<BTreeSet<_>>();
    let mut selected = requested
        .iter()
        .filter(|path| {
            matches!(
                source.manifest().entries.get(*path),
                Some(TreeEntry::File { .. } | TreeEntry::Hardlink(_))
            ) && others
                .iter()
                .all(|tree| !tree.manifest().entries.contains_key(*path))
                && source
                    .hardlink_sources()
                    .get(*path)
                    .is_none_or(|version| !other_inodes.contains(&version.inode_identity()))
        })
        .cloned()
        .collect::<BTreeSet<_>>();
    exclude_partial_inode_groups(source.manifest(), &mut selected);
    selected
}

/// Replaceable exact and projected layers of the original split-link source
/// snapshot. No independently declared file is part of these layers. The
/// exact source and its leases survive every projected attempt.
#[derive(Clone)]
pub(super) struct LiveSource {
    source: PreparedTree,
    metadata: BTreeSet<TreePath>,
    archives: BTreeSet<TreePath>,
    roles: ArchiveRoles,
    metadata_projection: bool,
    required: BTreeSet<TreePath>,
    exact_required: BTreeSet<TreePath>,
    attempted: BTreeSet<TreePath>,
    replacements: BTreeMap<TreePath, ReferenceReplacement>,
}

pub(super) struct LinkSourceUpdate {
    pub exact: PreparedTree,
    pub projected: PreparedTree,
    pub provenance: BTreeMap<TreePath, ArchiveInputProjection>,
}

impl LiveSource {
    #[cfg(test)]
    pub(super) const fn new(
        source: PreparedTree,
        metadata: BTreeSet<TreePath>,
        archives: BTreeSet<TreePath>,
    ) -> Self {
        Self {
            source,
            roles: ArchiveRoles::new(!archives.is_empty()),
            metadata_projection: !metadata.is_empty(),
            metadata,
            archives,
            required: BTreeSet::new(),
            exact_required: BTreeSet::new(),
            attempted: BTreeSet::new(),
            replacements: BTreeMap::new(),
        }
    }

    /// Reuse the approved representation choice, but never trust a prior
    /// receipt to authorize projection. Current linker roles must still prove
    /// eligibility. Exact inputs may have independent runtime consumers that
    /// were not part of the recorded final linker argv.
    pub(super) fn constrain_replay(&mut self, seed: &RuntimeSeed) {
        self.exact_required.extend(
            self.archives
                .intersection(&seed.content)
                .filter(|path| !seed.archive_projections.contains(*path))
                .cloned(),
        );
        // Exact candidate paths can have been retained for an independent
        // observer, not the final linker's argv. Reconstruct their original
        // source layer as well as preventing an unauthorized projection.
        self.required.extend(
            self.metadata
                .union(&self.exact_required)
                .filter(|path| seed.content.contains(*path))
                .cloned(),
        );
    }

    pub(super) const fn request(&self) -> link_inputs::ProjectionRequest {
        link_inputs::ProjectionRequest {
            metadata: self.metadata_projection,
            archives: self.roles.enabled(),
        }
    }

    /// Qualify actual linker roles before admitting the next attempt. An
    /// opaque or independent consumer restores the exact original for the
    /// remainder of this action. Never install a conflicting second input.
    pub(super) fn observe(
        &mut self,
        captured: &mut link_inputs::CapturedInputs,
        others: &[&PreparedTree],
        native: Option<&NativePreparation>,
    ) -> Result<LinkSourceUpdate> {
        self.observe_with(
            &mut captured.trees,
            (
                captured.metadata_projection,
                captured.archive_projection.as_ref(),
            ),
            others,
            |source, missing| derive_for_native(source, missing, native),
        )
    }

    fn observe_with(
        &mut self,
        trees: &mut [PreparedTree],
        (metadata, archives): (bool, Option<&BTreeSet<TreePath>>),
        others: &[&PreparedTree],
        derive: impl FnOnce(
            &PreparedTree,
            &BTreeSet<TreePath>,
        ) -> Result<BTreeMap<TreePath, ReferenceReplacement>>,
    ) -> Result<LinkSourceUpdate> {
        self.metadata_projection &= metadata;
        self.roles.observe(trees, archives);
        self.required.extend(
            trees
                .iter()
                .flat_map(|tree| tree.manifest().entries.keys().cloned()),
        );
        let selected = self.qualify_archives(trees, others);
        let missing = selected
            .difference(&self.attempted)
            .cloned()
            .collect::<BTreeSet<_>>();
        self.replacements.extend(derive(&self.source, &missing)?);
        self.attempted.extend(missing);
        let replacements = self
            .replacements
            .iter()
            .filter(|(path, _)| selected.contains(*path))
            .map(|(path, replacement)| (path.clone(), replacement.clone()))
            .collect::<BTreeMap<_, _>>();
        self.remove_projected_captures(trees, &replacements)?;
        self.materialize(replacements)
    }

    fn qualify_archives(
        &mut self,
        trees: &[PreparedTree],
        others: &[&PreparedTree],
    ) -> BTreeSet<TreePath> {
        let mut selected = self
            .roles
            .selected_from(&self.archives, &self.source, others);
        selected.retain(|path| !self.exact_required.contains(path) && self.required.contains(path));
        // A newly discovered alias may live in a different captured package.
        // Per-tree hardlink entries alone cannot represent that relationship;
        // compare the actual source inode provenance before changing bytes.
        let independent_inodes = trees
            .iter()
            .flat_map(PreparedTree::hardlink_sources)
            .filter(|(path, _)| !selected.contains(*path))
            .map(|(_, version)| version.inode_identity())
            .collect::<BTreeSet<_>>();
        selected.retain(|path| {
            self.source
                .hardlink_sources()
                .get(path)
                .is_none_or(|version| !independent_inodes.contains(&version.inode_identity()))
        });
        for tree in trees {
            exclude_partial_inode_groups(tree.manifest(), &mut selected);
        }
        exclude_partial_inode_groups(self.source.manifest(), &mut selected);
        self.exact_required.extend(
            self.roles
                .selected
                .intersection(&self.archives)
                .filter(|path| self.required.contains(*path) && !selected.contains(*path))
                .cloned(),
        );
        selected
    }

    fn remove_projected_captures(
        &self,
        trees: &mut [PreparedTree],
        replacements: &BTreeMap<TreePath, ReferenceReplacement>,
    ) -> Result<()> {
        // Captured packages refer to exact caller bytes; validate them before
        // suppressing duplicate entries already supplied by the projected
        // source. Unrelated paths and original bytes remain authoritative.
        for tree in trees {
            for (path, replacement) in replacements {
                if let Some(entry) = tree.manifest().entries.get(path) {
                    let entry = resolve_hardlink(tree.manifest(), entry)
                        .context("missing captured hardlink target")?;
                    let original = source_entry(self.source.manifest(), path)
                        .context("missing original projected input")?;
                    ensure!(
                        matches!((entry, original), (TreeEntry::File { blob, metadata }, TreeEntry::File { blob: original, metadata: original_metadata }) if *blob == replacement.original && blob == original && metadata.mode & 0o100 == original_metadata.mode & 0o100),
                        "projected linker input changed after source capture: {path:?}"
                    );
                }
            }
            if replacements
                .keys()
                .any(|path| tree.manifest().entries.contains_key(path))
            {
                *tree = tree.select_paths(
                    tree.manifest()
                        .entries
                        .keys()
                        .filter(|path| !replacements.contains_key(*path))
                        .cloned(),
                )?;
            }
        }
        Ok(())
    }

    /// New independently captured inode classes must remain exact, including
    /// aliases discovered by the runtime observer rather than the linker.
    pub(super) fn restore_independent(
        &mut self,
        tree: &PreparedTree,
        previous: &BTreeMap<TreePath, ArchiveInputProjection>,
    ) -> Result<Option<LinkSourceUpdate>> {
        let paths = previous.keys().cloned().collect();
        let selected = eligible_source_paths(&self.source, &paths, &[tree]);
        self.restore_removed(&paths, &selected)
    }

    fn restore_removed(
        &mut self,
        previous: &BTreeSet<TreePath>,
        selected: &BTreeSet<TreePath>,
    ) -> Result<Option<LinkSourceUpdate>> {
        if previous == selected {
            return Ok(None);
        }
        self.exact_required
            .extend(previous.difference(selected).cloned());
        let replacements = self
            .replacements
            .iter()
            .filter(|(path, _)| selected.contains(*path))
            .map(|(path, replacement)| (path.clone(), replacement.clone()))
            .collect();
        self.materialize(replacements).map(Some)
    }

    /// A discarded attempt cannot qualify a projected archive for a later
    /// attempt. If its linker no longer uses the archive, retain original
    /// bytes for any independent observation or drop the unused projection.
    pub(super) fn finish_attempt(
        &mut self,
        actual: &BTreeSet<TreePath>,
        observed: &BTreeSet<TreePath>,
        previous: &BTreeMap<TreePath, ArchiveInputProjection>,
    ) -> Result<Option<LinkSourceUpdate>> {
        let paths: BTreeSet<_> = previous.keys().cloned().collect();
        let mut selected = paths.intersection(actual).cloned().collect();
        exclude_partial_inode_groups(self.source.manifest(), &mut selected);
        if paths == selected {
            return Ok(None);
        }
        self.required.retain(|path| {
            !paths.contains(path) || actual.contains(path) || observed.contains(path)
        });
        self.restore_removed(&paths, &selected)
    }

    fn materialize(
        &self,
        replacements: BTreeMap<TreePath, ReferenceReplacement>,
    ) -> Result<LinkSourceUpdate> {
        let provenance = replacements
            .iter()
            .map(|(path, replacement)| {
                (
                    path.clone(),
                    ArchiveInputProjection {
                        original: replacement.original,
                        projected: replacement.projected,
                    },
                )
            })
            .collect();
        let mut kept = self
            .source
            .manifest()
            .entries
            .keys()
            .filter(|path| {
                self.required.contains(*path)
                    || (!self.metadata_projection && self.metadata.contains(*path))
                    || (!self.roles.enabled() && self.archives.contains(*path))
            })
            .cloned()
            .collect::<BTreeSet<_>>();
        // Keep exact inode groups intact when any member is needed.
        for (path, entry) in &self.source.manifest().entries {
            if let TreeEntry::Hardlink(target) = entry
                && (kept.contains(path) || kept.contains(target))
            {
                kept.insert(path.clone());
                kept.insert(target.clone());
            }
        }
        for (path, entry) in &self.source.manifest().entries {
            if let TreeEntry::Hardlink(target) = entry
                && kept.contains(target)
            {
                kept.insert(path.clone());
            }
        }
        let exact = self.source.select_paths(
            kept.into_iter()
                .filter(|path| !replacements.contains_key(path)),
        )?;
        let projected = self
            .source
            .select_paths(replacements.keys().cloned())?
            .replace_file_references(replacements)?;
        Ok(LinkSourceUpdate {
            exact,
            projected,
            provenance,
        })
    }
}

pub(super) fn derive_for_native(
    source: &PreparedTree,
    paths: &BTreeSet<TreePath>,
    native: Option<&NativePreparation>,
) -> Result<BTreeMap<TreePath, ReferenceReplacement>> {
    derive(
        source,
        paths,
        |session, originals| {
            native.map_or_else(
                || Ok(vec![OwnerProjection::Unavailable; originals.len()]),
                |native| native.client.project_archive_batch(session, originals),
            )
        },
        |reference| {
            native
                .ok_or_else(|| anyhow::anyhow!("missing native archive owner transport"))?
                .client
                .reference_provider(reference)
        },
    )
}

fn resolve_hardlink<'a>(manifest: &'a TreeManifest, entry: &'a TreeEntry) -> Option<&'a TreeEntry> {
    match entry {
        TreeEntry::Hardlink(target) => manifest.entries.get(target),
        entry => Some(entry),
    }
}

fn source_entry<'a>(manifest: &'a TreeManifest, path: &TreePath) -> Option<&'a TreeEntry> {
    resolve_hardlink(manifest, manifest.entries.get(path)?)
}

struct Pending {
    original: BlobRef,
    paths: Vec<TreePath>,
}

fn pending(source: &PreparedTree, paths: &BTreeSet<TreePath>) -> BTreeMap<ContentId, Pending> {
    let mut groups = BTreeMap::<ContentId, Pending>::new();
    for path in paths {
        let entry = source_entry(source.manifest(), path);
        let Some(TreeEntry::File { blob, .. }) = entry else {
            continue;
        };
        groups
            .entry(blob.id)
            .or_insert_with(|| Pending {
                original: *blob,
                paths: Vec::new(),
            })
            .paths
            .push(path.clone());
    }
    groups
}

fn add_replacements(
    pending: &Pending,
    replacement: &ReferenceReplacement,
    replacements: &mut BTreeMap<TreePath, ReferenceReplacement>,
) {
    for path in &pending.paths {
        replacements.insert(
            path.clone(),
            ReferenceReplacement {
                original: replacement.original,
                projected: replacement.projected,
                provider: replacement.provider.clone(),
            },
        );
    }
}

fn derive_local(
    source: &PreparedTree,
    pending: &Pending,
    replacements: &mut BTreeMap<TreePath, ReferenceReplacement>,
) -> Result<()> {
    if let Some(replacement) = source.project_local_archive(pending.original)? {
        add_replacements(pending, &replacement, replacements);
    }
    Ok(())
}

pub(super) fn derive(
    source: &PreparedTree,
    paths: &BTreeSet<TreePath>,
    mut project: impl FnMut(Ticket, &[BlobRef]) -> Result<Vec<OwnerProjection>>,
    mut provider: impl FnMut(IntermediateReference) -> Result<ReferenceBlobProvider>,
) -> Result<BTreeMap<TreePath, ReferenceReplacement>> {
    let mut replacements = BTreeMap::new();
    let mut groups = BTreeMap::<Ticket, Vec<Pending>>::new();
    for pending in pending(source, paths).into_values() {
        if let Some(session) = source.retained_sessions(pending.original).min() {
            groups.entry(session).or_default().push(pending);
        } else {
            derive_local(source, &pending, &mut replacements)?;
        }
    }
    for (session, group) in groups {
        for batch in group.chunks(MAX_SOURCE_BATCH) {
            let references = batch
                .iter()
                .map(|pending| pending.original)
                .collect::<Vec<_>>();
            let outcomes = project(session, &references)?;
            ensure!(
                outcomes.len() == batch.len(),
                "invalid archive projection response count"
            );
            for (pending, outcome) in batch.iter().zip(outcomes) {
                let projected = match outcome {
                    OwnerProjection::Projected(blob) => blob,
                    OwnerProjection::Unchanged => continue,
                    OwnerProjection::Capacity | OwnerProjection::Unavailable => {
                        // Only an already-local exact source may replace an
                        // unavailable owner derivation. Never hydrate an input
                        // merely to discover an optional optimization.
                        derive_local(source, pending, &mut replacements)?;
                        continue;
                    }
                    OwnerProjection::Expired => anyhow::bail!("retained archive session expired"),
                };
                ensure!(
                    projected != pending.original,
                    "invalid unchanged projected identity"
                );
                let provider = provider(IntermediateReference {
                    session,
                    blob: projected,
                })?;
                add_replacements(
                    pending,
                    &ReferenceReplacement {
                        original: pending.original,
                        projected,
                        provider,
                    },
                    &mut replacements,
                );
            }
        }
    }
    Ok(replacements)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_runtime::{MappedTree, TreeMetadata};
    use std::io::Read;

    fn path(name: &str) -> Result<TreePath> {
        TreePath::new(name.as_bytes().to_vec())
    }
    fn blob(bytes: &[u8]) -> BlobRef {
        BlobRef {
            id: ContentId::of(bytes),
            size: bytes.len() as u64,
        }
    }

    fn retained(session: Ticket, bytes: &'static [u8]) -> ReferenceBlobProvider {
        ReferenceBlobProvider::retained(session, move |requested| {
            ensure!(requested == blob(bytes), "wrong exact content");
            Ok(crate::build_runtime::OpenedBlob::Reader(Box::new(
                std::io::Cursor::new(bytes),
            )))
        })
    }

    fn tree(paths: &[&str], session: Option<Ticket>) -> Result<PreparedTree> {
        let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
        let meta = TreeMetadata::compiler_file(0o644);
        for name in paths {
            if let Some(session) = session {
                mapping.add_reference(
                    path(name)?,
                    blob(b"original"),
                    meta,
                    retained(session, b"original"),
                )?;
            } else {
                mapping.add_bytes(path(name)?, b"original".to_vec(), meta)?;
            }
        }
        mapping.prepare()
    }

    #[test]
    fn exact_capture_roles_and_independent_inputs_win_over_equal_content() -> Result<()> {
        let names = [
            "selected",
            "independent",
            "not_captured",
            "native_archive",
            "overlap",
        ];
        let session = Ticket([1; 32]);
        let source = tree(&names, Some(session))?;
        let inputs = vec![tree(&["overlap"], None)?, source.clone(), tree(&[], None)?];
        let compiler = ["selected", "independent", "not_captured", "overlap"]
            .into_iter()
            .map(path)
            .collect::<Result<BTreeSet<_>>>()?;
        let observe = |roles: &mut ArchiveRoles, names: &[&str], archives: &[&str]| -> Result<()> {
            let trees = [tree(&[], None)?, tree(names, None)?];
            let archives = archives
                .iter()
                .map(|name| path(name))
                .collect::<Result<BTreeSet<_>>>()?;
            roles.observe(&trees, Some(&archives));
            Ok(())
        };
        let mut roles = ArchiveRoles::new(true);
        observe(
            &mut roles,
            &["selected", "independent", "native_archive", "overlap"],
            &["selected", "independent", "native_archive", "overlap"],
        )?;
        observe(&mut roles, &["independent"], &[])?;
        let selected = roles.selected(&compiler, &inputs);
        assert_eq!(selected, BTreeSet::from([path("selected")?]));
        let mut calls = 0;
        let replacements = derive(
            &source,
            &selected,
            |requested, originals| {
                calls += 1;
                assert_eq!(requested, session);
                assert_eq!(originals, [blob(b"original")]);
                Ok(vec![OwnerProjection::Projected(blob(b"projected"))])
            },
            |reference| {
                assert_eq!(
                    reference,
                    IntermediateReference {
                        session,
                        blob: blob(b"projected")
                    }
                );
                Ok(retained(session, b"projected"))
            },
        )?;
        assert_eq!(calls, 1);
        let projected = source.replace_file_references(replacements)?;
        let mut bytes = Vec::new();
        projected
            .open_blob(blob(b"projected").id)?
            .read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"projected");
        for name in names {
            let expected = if name == "selected" {
                blob(b"projected")
            } else {
                blob(b"original")
            };
            assert!(
                matches!(projected.manifest().entries[&path(name)?], TreeEntry::File { blob, .. } if blob == expected)
            );
        }
        roles.observe(&[], None);
        assert!(roles.selected(&compiler, &inputs).is_empty());
        Ok(())
    }

    fn verify_discarded_projection(
        live: &LiveSource,
        archives: &BTreeSet<TreePath>,
        provenance: &BTreeMap<TreePath, ArchiveInputProjection>,
        archive: &TreePath,
    ) -> Result<()> {
        // A projected input that disappears from the final link graph
        // must not survive merely because a discarded attempt selected it.
        let mut discarded = live.clone();
        let unused = discarded
            .finish_attempt(&BTreeSet::new(), &BTreeSet::new(), provenance)?
            .context("discarded projection was not removed")?;
        assert!(unused.exact.manifest().entries.is_empty());
        assert!(unused.projected.manifest().entries.is_empty());
        assert!(unused.provenance.is_empty());
        let mut independently_used = live.clone();
        let exact = independently_used
            .finish_attempt(&BTreeSet::new(), archives, provenance)?
            .context("independent observation was not restored")?;
        assert!(
            matches!(exact.exact.manifest().entries[archive], TreeEntry::File { blob: id, .. } if id == blob(b"original"))
        );
        assert!(exact.provenance.is_empty());
        let mut discovered = live.clone();
        let exact = discovered
            .restore_independent(&tree(&["lib.rlib"], None)?, provenance)?
            .context("independently discovered original was not restored")?;
        assert!(
            matches!(exact.exact.manifest().entries[archive], TreeEntry::File { blob: id, .. } if id == blob(b"original"))
        );
        assert!(exact.provenance.is_empty());

        Ok(())
    }

    #[test]
    fn live_projection_keeps_exact_inputs_for_new_opaque_consumer() -> Result<()> {
        let session = Ticket([7; 32]);
        let source = tree(&["lib.rlib", "lib.rmeta"], Some(session))?;
        let archive = path("lib.rlib")?;
        let metadata = path("lib.rmeta")?;
        let archives = BTreeSet::from([archive.clone()]);
        let mut live = LiveSource::new(
            source.clone(),
            BTreeSet::from([metadata.clone()]),
            archives.clone(),
        );
        let mut capture = [tree(&[], None)?, tree(&["lib.rlib", "libnative.a"], None)?];
        let update = live.observe_with(
            &mut capture,
            (true, Some(&archives)),
            &[],
            |source, paths| {
                derive(
                    source,
                    paths,
                    |owner, originals| {
                        assert_eq!(owner, session);
                        assert_eq!(originals, [blob(b"original")]);
                        Ok(vec![OwnerProjection::Projected(blob(b"projected"))])
                    },
                    |_| Ok(retained(session, b"projected")),
                )
            },
        )?;
        let LinkSourceUpdate {
            exact,
            projected,
            provenance,
        } = update;
        assert!(!exact.manifest().entries.contains_key(&archive));
        assert_eq!(provenance[&archive].original, blob(b"original"));
        assert_eq!(provenance[&archive].projected, blob(b"projected"));
        assert!(
            matches!(projected.manifest().entries[&archive], TreeEntry::File { blob: id, .. } if id == blob(b"projected"))
        );
        assert!(!projected.manifest().entries.contains_key(&metadata));
        assert!(!capture[1].manifest().entries.contains_key(&archive));
        assert!(
            capture[1]
                .manifest()
                .entries
                .contains_key(&path("libnative.a")?)
        );
        let mut capture = [tree(&[], None)?, tree(&["lib.rlib"], None)?];
        let again =
            live.observe_with(&mut capture, (true, Some(&archives)), &[], |_, missing| {
                assert!(missing.is_empty());
                Ok(BTreeMap::new())
            })?;
        assert_eq!(again.projected.id(), projected.id());
        verify_discarded_projection(&live, &archives, &provenance, &archive)?;

        // The approved representation survives replay, but the earlier
        // receipt is not itself authority to project a new archive.
        let mut replayed = LiveSource::new(
            source.clone(),
            BTreeSet::from([metadata.clone()]),
            archives.clone(),
        );
        replayed.constrain_replay(&RuntimeSeed {
            content: BTreeSet::from([archive.clone(), metadata.clone()]),
            ..RuntimeSeed::default()
        });
        let mut capture = [tree(&[], None)?, tree(&["lib.rlib"], None)?];
        let exact =
            replayed.observe_with(&mut capture, (true, Some(&archives)), &[], |_, missing| {
                assert!(
                    missing.is_empty(),
                    "receipt's exact input was upgraded to a projection"
                );
                Ok(BTreeMap::new())
            })?;
        assert_eq!(exact.exact.id(), source.id());
        assert!(exact.projected.manifest().entries.is_empty());

        let mut opaque = [tree(&[], None)?, tree(&["lib.rlib", "lib.rmeta"], None)?];
        let restored = live.observe_with(&mut opaque, (false, None), &[], |_, missing| {
            assert!(missing.is_empty());
            Ok(BTreeMap::new())
        })?;
        assert_eq!(restored.exact.id(), source.id());
        assert!(restored.provenance.is_empty());
        assert!(restored.projected.manifest().entries.is_empty());
        assert!(opaque[1].manifest().entries.contains_key(&archive));
        assert!(opaque[1].manifest().entries.contains_key(&metadata));
        Ok(())
    }

    #[test]
    fn independent_alias_in_another_captured_package_retains_exact_inode() -> Result<()> {
        use crate::build_runtime::MappedMetadata;
        let temp = tempfile::tempdir()?;
        let archive = temp.path().canonicalize()?.join("archive.rlib");
        let alias = archive.with_file_name("opaque.rlib");
        std::fs::write(&archive, b"original")?;
        std::fs::hard_link(&archive, &alias)?;
        let capture = |name: &str, physical: &std::path::Path| -> Result<PreparedTree> {
            let mut mapping = MappedTree::new(TreeMetadata::COMPILER_DIRECTORY);
            mapping.add_file(
                path(name)?,
                physical.to_owned(),
                MappedMetadata::Normalize(TreeMetadata::COMPILER_DIRECTORY.modified),
            )?;
            mapping.prepare()
        };
        let source = capture("archive.rlib", &archive)?;
        let archive_path = path("archive.rlib")?;
        let selected = BTreeSet::from([archive_path.clone()]);
        let mut live = LiveSource::new(source, BTreeSet::new(), selected.clone());
        let mut trees = [
            capture("opaque.rlib", &alias)?,
            capture("archive.rlib", &archive)?,
        ];
        let update =
            live.observe_with(&mut trees, (true, Some(&selected)), &[], |_, missing| {
                assert!(
                    missing.is_empty(),
                    "projecting would change an independent alias's bytes"
                );
                Ok(BTreeMap::new())
            })?;
        assert!(update.provenance.is_empty());
        assert!(update.projected.manifest().entries.is_empty());
        assert!(
            matches!(update.exact.manifest().entries[&archive_path], TreeEntry::File { blob: id, .. } if id == blob(b"original"))
        );
        Ok(())
    }

    #[test]
    fn replay_retains_exact_archive_not_selected_by_final_linker() -> Result<()> {
        let source = tree(
            &["selected.rlib", "independent.rlib"],
            Some(Ticket([9; 32])),
        )?;
        let selected = path("selected.rlib")?;
        let independent = path("independent.rlib")?;
        let mut live = LiveSource::new(
            source,
            BTreeSet::new(),
            BTreeSet::from([selected.clone(), independent.clone()]),
        );
        let seed = RuntimeSeed {
            content: BTreeSet::from([selected.clone(), independent.clone()]),
            archive_projections: BTreeSet::from([selected.clone()]),
            ..RuntimeSeed::default()
        };
        live.constrain_replay(&seed);
        let mut captured = [tree(&[], None)?, tree(&["selected.rlib"], None)?];
        let update = live.observe_with(
            &mut captured,
            (true, Some(&BTreeSet::from([selected.clone()]))),
            &[],
            |source, paths| {
                assert_eq!(*paths, BTreeSet::from([selected.clone()]));
                derive(
                    source,
                    paths,
                    |owner, _| {
                        assert_eq!(owner, Ticket([9; 32]));
                        Ok(vec![OwnerProjection::Projected(blob(b"projected"))])
                    },
                    |_| Ok(retained(Ticket([9; 32]), b"projected")),
                )
            },
        )?;
        assert!(
            matches!(update.exact.manifest().entries[&independent], TreeEntry::File { blob: id, .. } if id == blob(b"original"))
        );
        assert!(
            matches!(update.projected.manifest().entries[&selected], TreeEntry::File { blob: id, .. } if id == blob(b"projected"))
        );
        assert_eq!(
            update.provenance.keys().collect::<Vec<_>>(),
            vec![&selected]
        );
        Ok(())
    }

    #[test]
    fn owner_derivation_is_batched_by_exact_content_and_keeps_unavailable_originals() -> Result<()>
    {
        let session = Ticket([1; 32]);
        let paths = ["one", "two"];
        let source = tree(&paths, Some(session))?;
        let selected = paths.into_iter().map(path).collect::<Result<_>>()?;
        for outcome in [
            OwnerProjection::Capacity,
            OwnerProjection::Unavailable,
            OwnerProjection::Unchanged,
        ] {
            let replacements = derive(
                &source,
                &selected,
                |group, originals| {
                    assert_eq!(group, session);
                    assert_eq!(originals, [blob(b"original")]);
                    Ok(vec![outcome])
                },
                |_| anyhow::bail!("unexpected provider"),
            )?;
            assert!(replacements.is_empty());
        }
        assert!(
            derive(
                &source,
                &selected,
                |_, _| Ok(vec![OwnerProjection::Expired]),
                |_| anyhow::bail!("unexpected provider")
            )
            .is_err()
        );
        let ordinary = tree(&paths, None)?;
        assert!(
            derive(
                &ordinary,
                &selected,
                |_, _| anyhow::bail!("must not fetch"),
                |_| anyhow::bail!("unexpected provider")
            )?
            .is_empty()
        );
        Ok(())
    }
}
