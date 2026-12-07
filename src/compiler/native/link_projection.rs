//! Combine compiler-selected binary dependency roles with the exact captured
//! final-link graph. Derive from exact prepared originals, never frontend inputs.
use super::{
    BlobRef, ContentId, IntermediateReference, PreparedTree, Ticket, TreeEntry, TreePath,
    link_inputs::CapturedInputs,
};
use crate::build_runtime::{
    OwnerProjection, ReferenceBlobProvider, ReferenceReplacement, wire::MAX_SOURCE_BATCH,
};
use anyhow::{Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct ArchiveRoles {
    enabled: bool,
    selected: BTreeSet<TreePath>,
    independent: BTreeSet<TreePath>,
}

impl ArchiveRoles {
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

    pub(super) fn observe(&mut self, capture: &CapturedInputs) {
        if !self.enabled {
            return;
        }
        let Some(archives) = &capture.archive_projection else {
            self.enabled = false;
            return;
        };
        self.selected.extend(archives.iter().cloned());
        for (index, tree) in capture.trees.iter().enumerate() {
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

    pub(super) fn selected(
        &self,
        compiler: &BTreeSet<TreePath>,
        inputs: &[PreparedTree],
    ) -> BTreeSet<TreePath> {
        if !self.enabled {
            return BTreeSet::new();
        }
        let source = &inputs[1];
        let mut selected = self
            .selected
            .intersection(compiler)
            .filter(|path| {
                !self.independent.contains(*path)
                    && source.manifest().entries.contains_key(*path)
                    && inputs.iter().enumerate().all(|(index, tree)| {
                        index == 1 || !tree.manifest().entries.contains_key(*path)
                    })
            })
            .cloned()
            .collect::<BTreeSet<_>>();
        // A regular-file class may also have an independent hardlink.
        // Leave the entire class exact unless every alias has both proofs.
        let mut blocked = BTreeSet::new();
        for (path, entry) in &source.manifest().entries {
            if let TreeEntry::Hardlink(target) = entry
                && (!selected.contains(path) || !selected.contains(target))
            {
                blocked.insert(target.clone());
            }
        }
        selected.retain(|path| match source.manifest().entries.get(path) {
            Some(TreeEntry::File { .. }) => !blocked.contains(path),
            Some(TreeEntry::Hardlink(target)) => !blocked.contains(target),
            _ => false,
        });
        selected
    }
}

struct Pending {
    original: BlobRef,
    paths: Vec<TreePath>,
}

fn pending(source: &PreparedTree, paths: &BTreeSet<TreePath>) -> BTreeMap<ContentId, Pending> {
    let mut groups = BTreeMap::<ContentId, Pending>::new();
    for path in paths {
        let entry = match source.manifest().entries.get(path) {
            Some(TreeEntry::Hardlink(target)) => source.manifest().entries.get(target),
            entry => entry,
        };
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
            Ok(Box::new(std::io::Cursor::new(bytes)))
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
        let capture = |names: &[&str], archives: &[&str]| -> Result<CapturedInputs> {
            Ok(CapturedInputs {
                environment: Default::default(),
                trees: vec![tree(&[], None)?, tree(names, None)?],
                metadata_projection: true,
                archive_projection: Some(
                    archives
                        .iter()
                        .map(|name| path(name))
                        .collect::<Result<_>>()?,
                ),
            })
        };
        let mut roles = ArchiveRoles::new(true);
        roles.observe(&capture(
            &["selected", "independent", "native_archive", "overlap"],
            &["selected", "independent", "native_archive", "overlap"],
        )?);
        roles.observe(&capture(&["independent"], &[])?);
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
        roles.observe(&CapturedInputs {
            environment: Default::default(),
            trees: vec![],
            metadata_projection: false,
            archive_projection: None,
        });
        assert!(roles.selected(&compiler, &inputs).is_empty());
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
