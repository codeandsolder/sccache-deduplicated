//! Plan reclamation from one immutable reverse-reference snapshot. A set of
//! roots can release content even when no individual member could release it.
use std::{
    cmp::{Ordering, Reverse},
    collections::{BTreeMap, BTreeSet, HashMap},
};

use anyhow::{Context, Result, ensure};
use redb::{ReadTransaction, ReadableDatabase, ReadableMultimapTable, ReadableTable};

use super::{
    DemandKind, EvictionObservation, EvictionTarget, Root, UsageRecord, UsageRoot, now_ms,
    reuse_utility,
};
use crate::{
    ActionKey, BlobRef, ContentId, ResultId, TreeId,
    store::{
        BLOB_ROOTS, BLOBS, DEMAND_GENERATION_KEY, NativeStore, PACKAGES, RESULT_ACTIONS, RESULTS,
        STORE_EPOCH, TREES, encoding, packages::PackageRecord,
    },
};

/// Estimated reclamation from a bounded root batch. Shared content is charged
/// exactly once, and only if all of its owners are in the batch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct ReclamationPlan {
    pub selected_roots: usize,
    /// Atomic retirement batches, including bounded partial-owner selections.
    pub selected_groups: usize,
    pub predicted_allocated_bytes: u64,
    pub predicted_shared_allocated_bytes: u64,
    /// Observation generation, absent for snapshots predating demand tracking.
    pub demand_generation: Option<u64>,
    /// Content with recorded demand among the exact predicted reclaimed union.
    pub predicted_demand_allocated_bytes: ReclamationDemand,
    pub pinned_allocated_bytes: u64,
    pub oversized_group_allocated_bytes: u64,
}

/// Allocation with recorded foreground-input or authorized-source demand.
///
/// Input and delivery can overlap; either counts the distinct union once.
/// All fields count allocated bytes. No observation is not evidence that
/// a blob is useless.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReclamationDemand {
    pub input: u64,
    pub delivery: u64,
    pub either: u64,
    pub current_generation: u64,
}

impl ReclamationDemand {
    pub(in crate::store) fn record(
        &mut self,
        allocated: u64,
        observations: &[Option<UsageRecord>; 2],
        generation: Option<u64>,
    ) {
        if observations[0].is_some() {
            self.input = self.input.saturating_add(allocated);
        }
        if observations[1].is_some() {
            self.delivery = self.delivery.saturating_add(allocated);
        }
        if observations.iter().any(Option::is_some) {
            self.either = self.either.saturating_add(allocated);
        }
        if generation.is_some_and(|generation| {
            observations
                .iter()
                .flatten()
                .any(|record| record.demand_generation == generation)
        }) {
            self.current_generation = self.current_generation.saturating_add(allocated);
        }
    }

    pub(in crate::store) const fn merge(&mut self, other: Self) {
        self.input = self.input.saturating_add(other.input);
        self.delivery = self.delivery.saturating_add(other.delivery);
        self.either = self.either.saturating_add(other.either);
        self.current_generation = self
            .current_generation
            .saturating_add(other.current_generation);
    }
}

#[derive(Default)]
struct GroupAllocation {
    total: u64,
    demand: ReclamationDemand,
}

type IndexedEntry<'a, V> = redb::Result<(redb::AccessGuard<'a, &'static [u8; 32]>, V)>;

// All three index tables use the same lexicographic digest order. Walk them
// together instead of performing two additional B-tree searches per blob.
// The allocation table also contains pending deletions, which are skipped.
// A missing live key is still an index inconsistency, not zero allocation.
fn next_at<'a, V>(
    entries: &mut impl Iterator<Item = IndexedEntry<'a, V>>,
    id: &[u8; 32],
) -> Result<Option<V>> {
    for entry in entries {
        let (key, value) = entry?;
        match key.value().cmp(id) {
            Ordering::Less => (),
            Ordering::Equal => return Ok(Some(value)),
            Ordering::Greater => return Ok(None),
        }
    }
    Ok(None)
}

pub(super) struct EvictionPlan {
    pub(super) targets: Vec<EvictionTarget>,
    // Consecutive selections of whole owner sets commit atomically.
    pub(super) batch_ends: Vec<usize>,
    pub(super) report: ReclamationPlan,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RootKind {
    Ordinary,
    Advisory,
    Package,
    Singleton,
}

#[derive(Clone, Copy)]
struct RootInfo {
    target: EvictionTarget,
    usage: Option<UsageRecord>,
    logical: u64,
    // Fractional physical ownership estimates progress for owner sets that
    // cannot fit in one bounded pass. They are never reported as reclaimed.
    fair_share: u128,
    demand_share: u128,
    demand_last_used: u64,
    pinned: bool,
    kind: RootKind,
}

impl RootInfo {
    const fn new(target: EvictionTarget, usage: Option<UsageRecord>, pinned: bool) -> Self {
        Self {
            target,
            usage,
            logical: 0,
            fair_share: 0,
            demand_share: 0,
            demand_last_used: 0,
            pinned,
            kind: RootKind::Ordinary,
        }
    }

    fn utility(self, observed: u64) -> u64 {
        // A canonical singleton is just a content-retention record, not a
        // reusable compiler filesystem or action result. Demand for its
        // content is accounted once per blob, not once for every owner.
        if self.kind == RootKind::Singleton {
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
                index.roots[root].kind = RootKind::Advisory;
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
            index.roots[tree].kind = RootKind::Package;
        }
        Ok(index)
    }
    fn observe_blob_owners(&mut self, owners: &[usize], blob: BlobRef) -> Result<()> {
        // Derive the canonical retention identity rather than decoding
        // potentially huge manifests on every pressure pass.
        let mut retention = None;
        for &root in owners {
            let root = &mut self.roots[root];
            root.logical = root.logical.saturating_add(blob.size);
            if root.kind == RootKind::Ordinary
                && let EvictionTarget::Tree(id) = root.target
            {
                let singleton = match retention {
                    Some(id) => id,
                    None => {
                        let id = NativeStore::blob_retention_manifest(blob)?.id()?;
                        retention = Some(id);
                        id
                    }
                };
                if id == singleton {
                    root.kind = RootKind::Singleton;
                }
            }
        }
        Ok(())
    }

    fn collect_groups(
        &mut self,
        read: &ReadTransaction,
        usage: &BTreeMap<UsageRoot, UsageRecord>,
        pinned_blobs: &BTreeSet<ContentId>,
        limit: usize,
        observed: u64,
        report: &mut ReclamationPlan,
    ) -> Result<HashMap<Vec<usize>, GroupAllocation>> {
        let blobs = read.open_table(BLOBS)?;
        let owners = read.open_multimap_table(BLOB_ROOTS)?;
        let allocations = crate::store::allocation::allocated(read)?;
        let mut allocation_entries = allocations.iter()?;
        let mut owner_entries = owners.iter()?;
        let mut groups = HashMap::<Vec<usize>, GroupAllocation>::new();
        let mut current = Vec::new();
        for entry in blobs.iter()? {
            let (id, logical) = entry?;
            let id = ContentId(*id.value());
            let logical = logical.value();
            let allocated = next_at(&mut allocation_entries, &id.0)?
                .context("missing indexed allocation")?
                .value();
            current.clear();
            for owner in next_at(&mut owner_entries, &id.0)?
                .context("indexed eviction blob has no reverse reference")?
            {
                current.push(self.index(owner?.value())?);
            }
            current.sort_unstable();
            current.dedup();
            ensure!(
                !current.is_empty(),
                "indexed eviction blob has no reverse reference"
            );
            self.observe_blob_owners(&current, BlobRef { id, size: logical })?;
            if pinned_blobs.contains(&id) || current.iter().any(|&root| self.roots[root].pinned) {
                report.pinned_allocated_bytes =
                    report.pinned_allocated_bytes.saturating_add(allocated);
                continue;
            }
            // Before the new demand tracker observes an artifact, its
            // singleton access history is useful prior evidence. Do not
            // add that history a second time as independent root utility.
            let prior = current.iter().find_map(|&root| {
                let root = &self.roots[root];
                (root.kind == RootKind::Singleton)
                    .then_some(root.usage)
                    .flatten()
            });
            let demand = content_demand(usage, id, prior, logical, observed);
            // Fixed-point shares preserve the ability to make progress
            // even when a tiny blob is owned by many historical roots.
            let share = (u128::from(allocated) << 32) / current.len() as u128;
            // Charge the loss of collateral content as well as that of the
            // candidate's defining group. Dividing by owner count avoids
            // counting one hot blob several times when its owners co-evict.
            let demand_share = (u128::from(demand.utility) << 32) / current.len() as u128;
            for &root in &current {
                let info = &mut self.roots[root];
                info.fair_share = info.fair_share.saturating_add(share);
                info.demand_share = info.demand_share.saturating_add(demand_share);
                info.demand_last_used = info.demand_last_used.max(demand.last_used);
            }
            if current.len() > limit {
                report.oversized_group_allocated_bytes = report
                    .oversized_group_allocated_bytes
                    .saturating_add(allocated);
            } else if allocated != 0 {
                let group = groups.entry(current.clone()).or_default();
                group.total = group.total.saturating_add(allocated);
                group
                    .demand
                    .record(allocated, &demand.observations, report.demand_generation);
            }
        }

        Ok(groups)
    }

    fn select(
        &self,
        groups: HashMap<Vec<usize>, GroupAllocation>,
        limit: usize,
        observed: u64,
        mut report: ReclamationPlan,
    ) -> EvictionPlan {
        // Every candidate is a complete owner set for at least one blob.
        // Sort by lost utility per allocated byte, not by whether one root
        // could independently release any bytes. Deterministic identity
        // tie-breaks make replay and diagnostics reproducible.
        let mut ranked = groups
            .iter()
            .map(|(group, weight)| {
                (
                    score(&self.roots, group, weight.total, observed),
                    group.as_slice(),
                )
            })
            .collect::<Vec<_>>();
        ranked.sort_unstable();

        let mut selected = vec![false; self.roots.len()];
        let mut targets = Vec::with_capacity(limit.min(self.roots.len()));
        let mut batch_ends = Vec::new();
        for (_, group) in ranked {
            let needed = group.iter().filter(|&&id| !selected[id]).count();
            if needed == 0 || needed > limit - targets.len() {
                continue;
            }
            for &root in group {
                if !selected[root] {
                    selected[root] = true;
                    targets.push(self.roots[root].target);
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
            let mut partial = self
                .roots
                .iter()
                .enumerate()
                .filter(|&(id, root)| !selected[id] && !root.pinned && root.fair_share != 0)
                .map(|(id, root)| {
                    let allocated = u64::try_from(root.fair_share >> 32)
                        .unwrap_or(u64::MAX)
                        .max(1);
                    (score(&self.roots, &[id], allocated, observed), id)
                })
                .collect::<Vec<_>>();
            partial.sort_unstable();
            for (_, id) in partial.into_iter().take(limit - targets.len()) {
                selected[id] = true;
                targets.push(self.roots[id].target);
                batch_ends.push(targets.len());
            }
        }

        // Sum the exact union, including groups covered incidentally by
        // another selection. Do not claim fractional or pinned allocation.
        for (group, weight) in groups {
            if group.iter().all(|&id| selected[id]) {
                report.predicted_allocated_bytes = report
                    .predicted_allocated_bytes
                    .saturating_add(weight.total);
                report.predicted_demand_allocated_bytes.merge(weight.demand);
                if group.len() > 1 {
                    report.predicted_shared_allocated_bytes = report
                        .predicted_shared_allocated_bytes
                        .saturating_add(weight.total);
                }
            }
        }
        report.selected_roots = targets.len();
        report.selected_groups = batch_ends.len();
        EvictionPlan {
            targets,
            batch_ends,
            report,
        }
    }
}

struct ContentDemand {
    utility: u64,
    last_used: u64,
    observations: [Option<UsageRecord>; 2],
}

// A blob may be staged locally and served to another peer. Use the stronger
// evidence rather than summing both populations and overvaluing duplication.
// Delivery includes speculative replica pulls, so do not equate it with a
// separate successful compiler use. The singleton score is only a prior.
fn content_demand(
    usage: &BTreeMap<UsageRoot, UsageRecord>,
    id: ContentId,
    prior: Option<UsageRecord>,
    logical: u64,
    observed: u64,
) -> ContentDemand {
    let observations = DemandKind::ALL.map(|kind| usage.get(&UsageRoot::Blob(id, kind)).copied());
    let records = if observations.iter().all(Option::is_none) {
        [prior, None]
    } else {
        observations
    };
    let mut utility = 0;
    let mut last_used = 0;
    for record in records.into_iter().flatten() {
        if logical != 0 {
            utility = utility.max(reuse_utility(Some(&record), logical, observed));
        }
        last_used = last_used.max(record.last_used_ms);
    }
    ContentDemand {
        utility,
        last_used,
        observations,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Score {
    non_advisory: bool,
    utility_per_byte: u128,
    potential: Reverse<u64>,
    last_used: u64,
}

fn score(roots: &[RootInfo], group: &[usize], allocated: u64, observed: u64) -> Score {
    let mut utility = 0_u128;
    let mut last_used = 0;
    let mut non_advisory = false;
    for &id in group {
        let root = roots[id];
        utility = utility
            .saturating_add(u128::from(root.utility(observed)) << 32)
            .saturating_add(root.demand_share);
        last_used = last_used
            .max(root.demand_last_used)
            .max(root.usage.map_or(0, |record| record.last_used_ms));
        non_advisory |= root.kind != RootKind::Advisory;
    }
    Score {
        non_advisory,
        utility_per_byte: utility.saturating_mul(1 << 20) / u128::from(allocated.max(1)),
        potential: Reverse(allocated),
        last_used,
    }
}

#[derive(Default)]
struct PlanningState {
    usage: BTreeMap<UsageRoot, UsageRecord>,
    pinned_actions: BTreeSet<ActionKey>,
    pinned_trees: BTreeSet<TreeId>,
    pinned_blobs: BTreeSet<ContentId>,
}

fn plan_snapshot(
    read: ReadTransaction,
    state: &PlanningState,
    limit: usize,
    observed: u64,
) -> Result<EvictionPlan> {
    let mut report = ReclamationPlan {
        demand_generation: read
            .open_table(STORE_EPOCH)?
            .get(DEMAND_GENERATION_KEY)?
            .map(|value| value.value()),
        ..Default::default()
    };
    if limit == 0 {
        return Ok(EvictionPlan {
            targets: Vec::new(),
            batch_ends: Vec::new(),
            report,
        });
    }
    let mut index = OwnerIndex::load(
        &read,
        &state.usage,
        &state.pinned_actions,
        &state.pinned_trees,
    )?;
    let groups = index.collect_groups(
        &read,
        &state.usage,
        &state.pinned_blobs,
        limit,
        observed,
        &mut report,
    )?;
    drop(read);
    Ok(index.select(groups, limit, observed, report))
}

pub(in crate::store) fn preview_reclamation(
    read: ReadTransaction,
    usage: BTreeMap<UsageRoot, UsageRecord>,
    limit: usize,
    observed: u64,
) -> Result<ReclamationPlan> {
    let state = PlanningState {
        usage,
        ..Default::default()
    };
    Ok(plan_snapshot(read, &state, limit, observed)?.report)
}

impl NativeStore {
    pub(super) fn plan_evictions(&self, limit: usize) -> Result<EvictionPlan> {
        let read = self.inner.db.begin_read()?;
        // Never hold the hot pin lock or the mutation lock across the graph
        // scan. Eviction revalidates the live pins and immutable IDs.
        let state = {
            let pins = self.inner.lock_pins()?;
            PlanningState {
                usage: pins.usage.clone(),
                pinned_actions: pins.actions.keys().copied().collect(),
                pinned_trees: pins.trees.keys().copied().collect(),
                pinned_blobs: pins.blobs.keys().copied().collect(),
            }
        };
        plan_snapshot(read, &state, limit, now_ms())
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
