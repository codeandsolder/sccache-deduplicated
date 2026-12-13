//! Plan reclamation from one immutable reverse-reference snapshot. A set of
//! roots can release content even when no individual member could release it.
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap},
};

use anyhow::{Context, Result, ensure};
use redb::{ReadTransaction, ReadableDatabase, ReadableMultimapTable, ReadableTable};

use super::{
    EvictionObservation, EvictionTarget, Root, UsageRecord, UsageRoot, now_ms, reuse_utility,
};
use crate::{
    ActionKey, BlobRef, ContentId, ResultId, TreeId,
    store::{
        BLOB_ROOTS, BLOBS, NativeStore, PACKAGES, RESULT_ACTIONS, RESULTS, TREES, encoding,
        packages::PackageRecord,
    },
};

/// Estimated reclamation from a bounded root batch. Shared content is charged
/// exactly once, and only if all of its owners are in the batch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReclamationPlan {
    pub selected_roots: usize,
    pub selected_groups: usize,
    pub predicted_allocated_bytes: u64,
    pub predicted_shared_allocated_bytes: u64,
    pub pinned_allocated_bytes: u64,
    pub oversized_group_allocated_bytes: u64,
}

pub(super) struct EvictionPlan {
    pub(super) targets: Vec<EvictionTarget>,
    // Consecutive selections of whole owner sets commit atomically.
    pub(super) batch_ends: Vec<usize>,
    pub(super) report: ReclamationPlan,
}

#[derive(Clone, Copy)]
struct RootInfo {
    target: EvictionTarget,
    usage: Option<UsageRecord>,
    logical: u64,
    // Fractional physical ownership estimates progress for owner sets that
    // cannot fit in one bounded pass. They are never reported as reclaimed.
    fair_share: u128,
    pinned: bool,
    non_advisory: bool,
    singleton_retention: bool,
    package: bool,
}

impl RootInfo {
    fn new(target: EvictionTarget, usage: Option<UsageRecord>, pinned: bool) -> Self {
        Self {
            target,
            usage,
            logical: 0,
            fair_share: 0,
            pinned,
            non_advisory: true,
            singleton_retention: false,
            package: false,
        }
    }

    fn utility(self, observed: u64) -> u64 {
        // A canonical singleton is just a content-retention record, not a
        // reusable compiler filesystem or action result. Demand for its
        // content is accounted once per blob, not once for every owner.
        if self.singleton_retention {
            0
        } else {
            reuse_utility(self.usage.as_ref(), self.logical, observed)
        }
    }
}

#[derive(Default)]
struct OwnerIndex {
    by_id: HashMap<[u8; 32], usize>,
    roots: Vec<RootInfo>,
}

impl OwnerIndex {
    fn insert(&mut self, id: [u8; 32], root: RootInfo) -> Result<()> {
        ensure!(
            self.by_id.insert(id, self.roots.len()).is_none(),
            "conflicting eviction root identity"
        );
        self.roots.push(root);
        Ok(())
    }

    fn index(&self, id: &[u8; 32]) -> Result<usize> {
        self.by_id
            .get(id)
            .copied()
            .context("unknown eviction blob owner")
    }

    fn load(
        read: &ReadTransaction,
        usage: &BTreeMap<UsageRoot, UsageRecord>,
        pinned_actions: &BTreeSet<ActionKey>,
        pinned_trees: &BTreeSet<TreeId>,
    ) -> Result<Self> {
        let mut index = Self::default();
        let aliases = read.open_multimap_table(RESULT_ACTIONS)?;
        for entry in read.open_table(RESULTS)?.iter()? {
            let (id, _) = entry?;
            let result = ResultId(*id.value());
            let mut owners = aliases.get(&result.0)?;
            ensure!(!owners.is_empty(), "missing native result alias");
            let mut pinned = false;
            for owner in &mut owners {
                pinned |= pinned_actions.contains(&ActionKey(*owner?.value()));
            }
            index.insert(
                result.0,
                RootInfo::new(
                    EvictionTarget::Result(result),
                    usage.get(&UsageRoot::Result(result)).copied(),
                    pinned,
                ),
            )?;
        }
        for entry in read.open_table(TREES)?.iter()? {
            let (id, _) = entry?;
            let tree = TreeId(*id.value());
            index.insert(
                tree.0,
                RootInfo::new(
                    EvictionTarget::Tree(tree),
                    usage.get(&UsageRoot::Tree(tree)).copied(),
                    pinned_trees.contains(&tree),
                ),
            )?;
        }
        #[cfg(target_os = "linux")]
        {
            let families = read.open_multimap_table(crate::store::incremental::TREE_FAMILIES)?;
            for entry in families.iter()? {
                let (id, _) = entry?;
                let root = index.index(id.value())?;
                index.roots[root].non_advisory = false;
            }
        }
        // A package and its expanded tree disappear in the same eviction.
        // Map both physical reverse-reference IDs to the same candidate.
        for entry in read.open_table(PACKAGES)?.iter()? {
            let (id, record) = entry?;
            let record: PackageRecord = encoding().decode(record.value())?;
            let tree = index.index(&record.tree.0)?;
            ensure!(
                index.by_id.insert(*id.value(), tree).is_none(),
                "conflicting eviction package identity"
            );
            index.roots[tree].non_advisory = true;
            index.roots[tree].package = true;
        }
        Ok(index)
    }
}

#[derive(Clone, Copy, Default)]
struct GroupWeight {
    allocated: u64,
    // A hot admitted input must not appear cold just because its historical
    // owning trees have not been looked up. Take the strongest observation
    // within this group without multiplying it by the number of owners.
    demand: u64,
    last_used: u64,
}

impl GroupWeight {
    fn add(&mut self, allocated: u64, demand: Option<&UsageRecord>, logical: u64, observed: u64) {
        self.allocated = self.allocated.saturating_add(allocated);
        if let Some(record) = demand {
            self.last_used = self.last_used.max(record.last_used_ms);
            if logical != 0 {
                self.demand = self
                    .demand
                    .max(reuse_utility(Some(record), logical, observed));
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Score {
    non_advisory: bool,
    utility_per_byte: u128,
    potential: Reverse<u64>,
    last_used: u64,
}

fn score(roots: &[RootInfo], group: &[usize], weight: GroupWeight, observed: u64) -> Score {
    let mut utility = u128::from(weight.demand);
    let mut last_used = weight.last_used;
    let mut non_advisory = false;
    for &id in group {
        let root = roots[id];
        utility = utility.saturating_add(u128::from(root.utility(observed)));
        last_used = last_used.max(root.usage.map_or(0, |record| record.last_used_ms));
        non_advisory |= root.non_advisory;
    }
    Score {
        non_advisory,
        utility_per_byte: utility.saturating_mul(1 << 20) / u128::from(weight.allocated.max(1)),
        potential: Reverse(weight.allocated),
        last_used,
    }
}

impl NativeStore {
    pub(super) fn plan_evictions(&self, limit: usize) -> Result<EvictionPlan> {
        let mut report = ReclamationPlan::default();
        if limit == 0 {
            return Ok(EvictionPlan {
                targets: Vec::new(),
                batch_ends: Vec::new(),
                report,
            });
        }
        let read = self.inner.db.begin_read()?;
        // Never hold the hot pin lock or the mutation lock across the graph
        // scan. Eviction revalidates the live pins and immutable IDs.
        let (usage, pinned_actions, pinned_trees, pinned_blobs) = {
            let pins = self.inner.lock_pins()?;
            (
                pins.usage.clone(),
                pins.actions.keys().copied().collect::<BTreeSet<_>>(),
                pins.trees.keys().copied().collect::<BTreeSet<_>>(),
                pins.blobs.keys().copied().collect::<BTreeSet<_>>(),
            )
        };
        let observed = now_ms();
        let mut index = OwnerIndex::load(&read, &usage, &pinned_actions, &pinned_trees)?;
        let blobs = read.open_table(BLOBS)?;
        let owners = read.open_multimap_table(BLOB_ROOTS)?;
        let allocations = crate::store::allocation::allocated(&read)?;
        let mut groups = HashMap::<Vec<usize>, GroupWeight>::new();
        let mut current = Vec::new();
        let mut fallback_demand = vec![GroupWeight::default(); index.roots.len()];
        for entry in blobs.iter()? {
            let (id, logical) = entry?;
            let id = ContentId(*id.value());
            let logical = logical.value();
            let allocated = allocations
                .get(&id.0)?
                .context("missing indexed allocation")?
                .value();
            current.clear();
            for owner in owners.get(&id.0)? {
                current.push(index.index(owner?.value())?);
            }
            current.sort_unstable();
            current.dedup();
            ensure!(
                !current.is_empty(),
                "indexed eviction blob has no reverse reference"
            );
            // Derive the canonical retention identity rather than decoding
            // every potentially huge tree manifest on every pressure pass.
            let retention = Self::blob_retention_manifest(BlobRef { id, size: logical })?.id()?;
            for &root in &current {
                let root = &mut index.roots[root];
                root.logical = root.logical.saturating_add(logical);
                if root.target == EvictionTarget::Tree(retention)
                    && root.non_advisory
                    && !root.package
                {
                    root.singleton_retention = true;
                }
            }
            if pinned_blobs.contains(&id) || current.iter().any(|&root| index.roots[root].pinned) {
                report.pinned_allocated_bytes =
                    report.pinned_allocated_bytes.saturating_add(allocated);
                continue;
            }
            // Before the new demand tracker observes an artifact, its
            // singleton access history is useful prior evidence. Do not
            // add that history a second time as independent root utility.
            let prior = current.iter().find_map(|&root| {
                let root = &index.roots[root];
                root.singleton_retention
                    .then_some(root.usage.as_ref())
                    .flatten()
            });
            let demand = usage.get(&UsageRoot::Blob(id)).or(prior);
            // Fixed-point shares preserve the ability to make progress
            // even when a tiny blob is owned by many historical roots.
            let share = (u128::from(allocated) << 32) / current.len() as u128;
            for &root in &current {
                index.roots[root].fair_share += share;
                fallback_demand[root].add(0, demand, logical, observed);
            }
            if current.len() > limit {
                report.oversized_group_allocated_bytes = report
                    .oversized_group_allocated_bytes
                    .saturating_add(allocated);
            } else if allocated != 0 {
                groups
                    .entry(current.clone())
                    .or_default()
                    .add(allocated, demand, logical, observed);
            }
        }

        // Every candidate is a complete owner set for at least one blob.
        // Sort by lost utility per allocated byte, not by whether one root
        // could independently release any bytes. Deterministic identity
        // tie-breaks make replay and diagnostics reproducible.
        let mut ranked = groups
            .iter()
            .map(|(group, weight)| {
                (
                    score(&index.roots, group, *weight, observed),
                    group.as_slice(),
                )
            })
            .collect::<Vec<_>>();
        ranked.sort_unstable();

        let mut selected = vec![false; index.roots.len()];
        let mut targets = Vec::with_capacity(limit.min(index.roots.len()));
        let mut batch_ends = Vec::new();
        for (_, group) in ranked {
            let needed = group.iter().filter(|&&id| !selected[id]).count();
            if needed == 0 || needed > limit - targets.len() {
                continue;
            }
            report.selected_groups += 1;
            for &root in group {
                if !selected[root] {
                    selected[root] = true;
                    targets.push(index.roots[root].target);
                }
            }
            batch_ends.push(targets.len());
            if targets.len() == limit {
                break;
            }
        }

        // If a remaining owner set is bigger than this pass (or no exact
        // group fits the remaining slots), remove low-utility participants.
        // Never select roots that only cover pinned content: deleting them
        // cannot advance reclamation until those pins are released.
        if targets.len() < limit {
            let mut partial = index
                .roots
                .iter()
                .enumerate()
                .filter(|&(id, root)| !selected[id] && !root.pinned && root.fair_share != 0)
                .map(|(id, root)| {
                    let mut weight = fallback_demand[id];
                    weight.allocated = u64::try_from(root.fair_share >> 32)
                        .unwrap_or(u64::MAX)
                        .max(1);
                    (score(&index.roots, &[id], weight, observed), id)
                })
                .collect::<Vec<_>>();
            partial.sort_unstable();
            for (_, id) in partial.into_iter().take(limit - targets.len()) {
                selected[id] = true;
                targets.push(index.roots[id].target);
                batch_ends.push(targets.len());
            }
        }

        // Sum the exact union, including groups covered incidentally by
        // another selection. Do not claim fractional or pinned allocation.
        for (group, weight) in groups {
            if group.iter().all(|&id| selected[id]) {
                report.predicted_allocated_bytes = report
                    .predicted_allocated_bytes
                    .saturating_add(weight.allocated);
                if group.len() > 1 {
                    report.predicted_shared_allocated_bytes = report
                        .predicted_shared_allocated_bytes
                        .saturating_add(weight.allocated);
                }
            }
        }
        report.selected_roots = targets.len();
        Ok(EvictionPlan {
            targets,
            batch_ends,
            report,
        })
    }

    // One owner-set selection, one commit. If any member acquired a lease
    // since planning, skip the set rather than partially discard its roots
    // without the anticipated reclaim. Live blob pins still protect GC.
    pub(super) fn evict_batch(
        &self,
        targets: &[EvictionTarget],
    ) -> Result<Vec<EvictionObservation>> {
        let mutation = self.inner.lock_mutations()?;
        let roots = targets.iter().map(|target| match *target {
            EvictionTarget::Result(id) => Root::Result(id),
            EvictionTarget::Tree(id) => Root::Tree(id),
        });
        let Some(claim) = self.inner.claim_evictions(mutation, roots)? else {
            return Ok(Vec::new());
        };
        if self.inner.lock_pins()?.evicting.len() != targets.len() {
            return Ok(Vec::new());
        }
        let write = self.inner.db.begin_write()?;
        let mut observations = Vec::new();
        let mut retired = Vec::new();
        for &target in targets {
            let (removed, root) = match target {
                EvictionTarget::Result(id) => {
                    (self.retire_result(&write, id)?, UsageRoot::Result(id))
                }
                EvictionTarget::Tree(id) => (
                    Self::retire_tree(&write, id)?.map(|bytes| (bytes, 0)),
                    UsageRoot::Tree(id),
                ),
            };
            if let Some((bytes, aliases)) = removed {
                observations.push(EvictionObservation {
                    target,
                    unreferenced_logical_bytes: bytes,
                    action_aliases: aliases,
                });
                retired.push(root);
            }
        }
        claim.commit_retirements(write, retired)?;
        Ok(observations)
    }
}
