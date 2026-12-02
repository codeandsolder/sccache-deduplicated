//! Exact source-tree differences. A line diff is a proposed alignment, not
//! evidence: verify the two immutable blob identities and every unchanged
//! span before accepting it.

use std::{collections::BTreeMap, ops::RangeInclusive};

use anyhow::{Context, Result, ensure};

use super::SourceSnapshot;
use crate::{BlobRef, ContentId, TreeEntry, TreeId, TreePath};

/// Zero-based starts and lengths, including zero-length insertions/deletions.
#[derive(Debug, Clone, Copy)]
pub struct LineEdit {
    pub old_start: usize,
    pub old_len: usize,
    pub new_start: usize,
    pub new_len: usize,
}

/// Verified old-source coordinates for a pair of immutable file contents.
#[derive(Debug)]
pub struct VerifiedLines {
    old: BlobRef,
    new: BlobRef,
    ranges: Vec<RangeInclusive<u64>>,
}

impl VerifiedLines {
    /// Verify that the edits account for every difference between two blobs.
    ///
    /// # Errors
    /// Wrong blob contents, missing edits, overlapping edits or out-of-range
    /// coordinates cannot produce verified line evidence.
    pub fn new(
        old: BlobRef,
        new: BlobRef,
        old_bytes: &[u8],
        new_bytes: &[u8],
        edits: &[LineEdit],
    ) -> Result<Self> {
        verify_blob(old, old_bytes)?;
        verify_blob(new, new_bytes)?;
        let before: Vec<_> = old_bytes.split_inclusive(|byte| *byte == b'\n').collect();
        let after: Vec<_> = new_bytes.split_inclusive(|byte| *byte == b'\n').collect();
        let mut old_pos = 0;
        let mut new_pos = 0;
        let mut ranges = Vec::with_capacity(edits.len());
        for edit in edits {
            ensure!(edit.old_len != 0 || edit.new_len != 0, "empty line edit");
            ensure!(
                edit.old_start >= old_pos && edit.new_start >= new_pos,
                "overlapping line edits"
            );
            let old_gap = before
                .get(old_pos..edit.old_start)
                .context("old edit start outside source")?;
            let new_gap = after
                .get(new_pos..edit.new_start)
                .context("new edit start outside source")?;
            ensure!(old_gap == new_gap, "line edits omit a changed source span");
            old_pos = edit
                .old_start
                .checked_add(edit.old_len)
                .context("old edit overflow")?;
            new_pos = edit
                .new_start
                .checked_add(edit.new_len)
                .context("new edit overflow")?;
            ensure!(
                old_pos <= before.len() && new_pos <= after.len(),
                "line edit outside source"
            );
            // Insertions touch both sides of the old boundary. An insertion
            // outside a previously mapped function cannot silently disappear.
            let (first, last) = if edit.old_len == 0 {
                (
                    edit.old_start.max(1),
                    old_pos.saturating_add(1).min(before.len()).max(1),
                )
            } else {
                (edit.old_start + 1, old_pos)
            };
            ranges.push(u64::try_from(first)?..=u64::try_from(last)?);
        }
        ensure!(
            before[old_pos..] == after[new_pos..],
            "line edits omit a changed source suffix"
        );
        ensure!(
            old == new || !ranges.is_empty(),
            "changed blob has no line edits"
        );
        Ok(Self { old, new, ranges })
    }
}

fn verify_blob(blob: BlobRef, bytes: &[u8]) -> Result<()> {
    ensure!(
        u64::try_from(bytes.len())? == blob.size && ContentId::of(bytes) == blob.id,
        "line diff blob does not match the source snapshot"
    );
    Ok(())
}

#[derive(Debug)]
pub(super) enum Change {
    Whole,
    Lines(Vec<RangeInclusive<u64>>),
}

/// Content-only change eligible for verified line-level refinement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobChange {
    pub before: BlobRef,
    pub after: BlobRef,
}

#[derive(Debug)]
pub struct SourceDelta {
    pub(super) before: TreeId,
    pub(super) after: TreeId,
    pub(super) root_changed: bool,
    pub(super) changes: BTreeMap<TreePath, Change>,
}

impl SourceDelta {
    /// Enumerate all differences in two verified source snapshots.
    ///
    /// The caller can supply a verified line diff for changed regular files.
    /// No diff, metadata changes, topology changes and aliases are accounted
    /// for as whole-file changes. No changed path can be silently dropped.
    ///
    /// # Errors
    /// Invalid trees, unreadable content or a mismatched line diff fail.
    pub fn between(
        before: &SourceSnapshot<'_>,
        after: &SourceSnapshot<'_>,
        lines: impl FnOnce(&BTreeMap<TreePath, BlobChange>) -> Result<BTreeMap<TreePath, VerifiedLines>>,
    ) -> Result<Self> {
        let before_id = before.id;
        let after_id = after.id;
        let mut changes = BTreeMap::new();
        let mut candidates = BTreeMap::new();
        // Ordered merge via the map's key union; this does not read unchanged
        // file bytes or depend on a Git diff's path list.
        let paths = before
            .tree
            .entries
            .keys()
            .chain(after.tree.entries.keys())
            .collect::<std::collections::BTreeSet<_>>();
        for path in paths {
            let old = before.tree.entries.get(path);
            let new = after.tree.entries.get(path);
            if old == new {
                // A hardlink's bytes and inode metadata follow its target.
                if let Some(TreeEntry::Hardlink(target)) = old
                    && before.tree.entries.get(target) != after.tree.entries.get(target)
                {
                    changes.insert(path.clone(), Change::Whole);
                }
                continue;
            }
            if let (
                Some(TreeEntry::File {
                    blob: old,
                    metadata: old_meta,
                }),
                Some(TreeEntry::File {
                    blob: new,
                    metadata: new_meta,
                }),
            ) = (old, new)
                && old_meta == new_meta
                && old != new
            {
                candidates.insert(
                    path.clone(),
                    BlobChange {
                        before: *old,
                        after: *new,
                    },
                );
            }
            changes.insert(path.clone(), Change::Whole);
        }
        // A single batched diff computation for the changed source files.
        // Any omitted candidate retains the whole-file backstop.
        for (path, diff) in lines(&candidates)? {
            let candidate = candidates
                .get(&path)
                .context("line diff for a noncandidate source")?;
            ensure!(
                diff.old == candidate.before && diff.new == candidate.after,
                "line diff belongs to a different file revision"
            );
            changes.insert(path, Change::Lines(diff.ranges));
        }
        Ok(Self {
            before: before_id,
            after: after_id,
            root_changed: before.tree.root != after.tree.root,
            changes,
        })
    }

    /// The exact ordered pair of source snapshot identities.
    #[must_use = "selection must use the matching source snapshots"]
    pub const fn snapshots(&self) -> (TreeId, TreeId) {
        (self.before, self.after)
    }
}
