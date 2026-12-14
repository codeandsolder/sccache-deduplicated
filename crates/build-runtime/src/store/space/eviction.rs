//! Maintain reclamation candidates from committed ownership and observation deltas.
//! Physical allocation is always counted once; the ranking is a heuristic,
//! not an authorization to retire a leased or changed root.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Mutex, PoisonError, TryLockError};

use anyhow::{Context, Result};
use redb::{Database, ReadTransaction, ReadableDatabase, WriteTransaction};

use super::{EvictionObservation, EvictionTarget, Root, UsageRecord, UsageRoot, now_ms};
use crate::{BlobResidency, ContentId, TreeId, store::NativeStore};

mod index;
use index::Graph;
mod residency;
use residency::{MembershipChanges, ResidencyCache};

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
        self.merge(Self::observed(
            allocated,
            observations[0].is_some(),
            observations[1].is_some(),
            generation.is_some_and(|generation| {
                observations
                    .iter()
                    .flatten()
                    .any(|record| record.demand_generation == generation)
            }),
        ));
    }

    const fn observed(allocated: u64, input: bool, delivery: bool, current: bool) -> Self {
        Self {
            input: if input { allocated } else { 0 },
            delivery: if delivery { allocated } else { 0 },
            either: if input || delivery { allocated } else { 0 },
            current_generation: if current { allocated } else { 0 },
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

    const fn subtract(&mut self, other: Self) {
        self.input -= other.input;
        self.delivery -= other.delivery;
        self.either -= other.either;
        self.current_generation -= other.current_generation;
    }
}

/// A bounded in-memory journal, never a second durable copy of the CAS
/// index. An unusually large unobserved mutation burst invalidates the
/// derived snapshot rather than accumulating arbitrarily old identifiers.
const MAX_CHANGES: usize = 262_144;

#[derive(Default)]
pub(in crate::store) struct ReclamationChanges {
    blobs: HashMap<ContentId, Option<u64>>,
    roots: HashSet<EvictionTarget>,
    membership: MembershipChanges,
}

impl ReclamationChanges {
    pub(in crate::store) fn blob(&mut self, id: ContentId) {
        self.blobs.entry(id).or_insert(None);
    }

    pub(in crate::store) fn installed(&mut self, id: ContentId, stored: u64) {
        self.blobs.insert(id, Some(stored));
    }

    pub(in crate::store) fn membership(&mut self, id: ContentId, present: bool) {
        self.blob(id);
        self.membership.record(id, present);
    }

    pub(in crate::store) fn root(&mut self, root: EvictionTarget) {
        self.roots.insert(root);
    }

    pub(in crate::store) fn oversized(&self) -> bool {
        self.blobs.len().saturating_add(self.roots.len()) > MAX_CHANGES
    }

    fn merge(&mut self, other: Self) {
        for (id, stored) in other.blobs {
            if let Some(stored) = stored {
                self.installed(id, stored);
            } else {
                self.blob(id);
            }
        }
        self.roots.extend(other.roots);
    }

    fn is_empty(&self) -> bool {
        self.blobs.is_empty() && self.roots.is_empty()
    }
}

#[derive(Default)]
struct PendingChanges {
    reclamation: Option<ReclamationChanges>,
    membership: Option<MembershipChanges>,
}

#[derive(Default)]
pub(in crate::store) struct ReclamationJournal {
    pending: Mutex<PendingChanges>,
    residency: Mutex<ResidencyCache>,
}

impl ReclamationJournal {
    /// Couple the index commit to the delta handoff. The journal lock is
    /// never held during planning or acquired while holding the hot pin
    /// lock. Unrelated readers do not wait for this transaction.
    pub(in crate::store) fn commit(
        &self,
        write: WriteTransaction,
        mut changes: ReclamationChanges,
    ) -> Result<()> {
        if changes.is_empty() {
            write.commit()?;
            return Ok(());
        }
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(error) = write.commit() {
            *pending = PendingChanges::default();
            return Err(error.into());
        }
        let membership = std::mem::take(&mut changes.membership);
        if let Some(batch) = pending.membership.as_mut() {
            batch.merge(membership);
            if batch.len() > MAX_CHANGES {
                pending.membership = None;
            }
        }
        if let Some(batch) = pending.reclamation.as_mut() {
            batch.merge(changes);
            if batch.oversized() {
                pending.reclamation = None;
            }
        }
        drop(pending);
        Ok(())
    }

    fn snapshot(&self, db: &Database) -> Result<(ReadTransaction, Option<ReclamationChanges>)> {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let read = db.begin_read()?;
        let changes = pending.reclamation.replace(ReclamationChanges::default());
        drop(pending);
        Ok((read, changes))
    }

    fn is_current(&self) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reclamation
            .as_ref()
            .is_some_and(ReclamationChanges::is_empty)
    }

    fn invalidate(&self) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reclamation = None;
    }

    pub(in crate::store) fn residency(&self, db: &Database) -> Result<Option<BlobResidency>> {
        let mut cache = self
            .residency
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (read, changes) = {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            if pending
                .membership
                .as_ref()
                .is_some_and(MembershipChanges::is_empty)
            {
                drop(pending);
                return Ok(cache.snapshot());
            }
            let read = db.begin_read()?;
            let changes = pending.membership.replace(MembershipChanges::default());
            drop(pending);
            (read, changes)
        };
        let result = cache.refresh(&read, changes);
        if result.is_err() {
            *cache = ResidencyCache::default();
            self.pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .membership = None;
        }
        drop(cache);
        result
    }
}

#[derive(Default)]
pub(in crate::store) struct ReclamationIndex(Option<Graph>);

pub(super) struct EvictionPlan {
    pub(super) targets: Vec<EvictionTarget>,
    pub(super) batch_ends: Vec<usize>,
    pub(super) report: ReclamationPlan,
}

pub(in crate::store) fn preview_reclamation(
    read: &ReadTransaction,
    usage: &BTreeMap<UsageRoot, UsageRecord>,
    limit: usize,
    observed: u64,
) -> Result<ReclamationPlan> {
    let mut graph = Graph::load(read, observed)?;
    graph.observe_all(usage, &HashSet::new(), &HashSet::new())?;
    graph.refresh_ranks()?;
    Ok(graph.select(limit, u64::MAX).report)
}

impl NativeStore {
    #[cfg(test)]
    pub(super) fn plan_evictions(&self, limit: usize) -> Result<EvictionPlan> {
        self.plan_evictions_for(limit, u64::MAX)
    }

    pub(super) fn plan_evictions_for(&self, limit: usize, needed: u64) -> Result<EvictionPlan> {
        self.with_reclamation_graph(false, |graph, _, now| {
            graph.rebase(now)?;
            graph.refresh_ranks()?;
            Ok(graph.select(limit, needed))
        })
    }

    pub(super) fn distribution_from_graph(&self) -> Result<crate::analytics::CacheDistribution> {
        self.with_reclamation_graph(true, |graph, report, now| {
            graph.distribution(report.context("missing analytics snapshot")?, now)
        })
    }

    fn with_reclamation_graph<T>(
        &self,
        analytics: bool,
        inspect: impl FnOnce(&mut Graph, Option<crate::analytics::CacheDistribution>, u64) -> Result<T>,
    ) -> Result<T> {
        let mut index = self
            .inner
            .reclamation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let result = self.inspect_reclamation_graph(&mut index, analytics, inspect);
        drop(index);
        result
    }

    // Healthy maintenance must not wait behind a cold analytics scan.
    pub(super) fn retention_candidates(&self, limit: usize) -> Result<Vec<TreeId>> {
        let mut index = match self.inner.reclamation.try_lock() {
            Ok(index) => index,
            Err(TryLockError::WouldBlock) => return Ok(Vec::new()),
            Err(TryLockError::Poisoned(error)) => error.into_inner(),
        };
        let result = if let Some(graph) = index.0.as_mut()
            && self.inner.reclamation_changes.is_current()
        {
            self.select_retention_candidates(graph, limit)
        } else {
            self.inspect_reclamation_graph(&mut index, false, |graph, _, _| {
                self.select_retention_candidates(graph, limit)
            })
        };
        drop(index);
        result
    }

    fn select_retention_candidates(&self, graph: &mut Graph, limit: usize) -> Result<Vec<TreeId>> {
        if !graph.has_compaction_candidates() {
            return Ok(Vec::new());
        }
        let pins = self.inner.lock_pins()?;
        let candidates = graph.compaction_candidates(limit, |id| pins.trees.contains_key(&id));
        drop(pins);
        Ok(candidates)
    }

    fn inspect_reclamation_graph<T>(
        &self,
        index: &mut ReclamationIndex,
        analytics: bool,
        inspect: impl FnOnce(&mut Graph, Option<crate::analytics::CacheDistribution>, u64) -> Result<T>,
    ) -> Result<T> {
        let result = (|| {
            let (read, changes) = self.inner.reclamation_changes.snapshot(&self.inner.db)?;
            let now = now_ms();
            let (graph, touched, reset) =
                if let (Some(graph), Some(changes)) = (index.0.as_mut(), changes) {
                    let touched = graph.sync(&read, changes, self)?;
                    (graph, touched, false)
                } else {
                    (
                        index.0.insert(Graph::load(&read, now)?),
                        ReclamationChanges::default(),
                        true,
                    )
                };
            let report = if analytics {
                graph.observe_live(self, touched, reset)?;
                graph.enable_analytics(&read, self)?;
                let report =
                    super::analytics::start_distribution(&read, self.inner.demand_generation)?;
                drop(read);
                Some(report)
            } else {
                drop(read);
                graph.observe_live(self, touched, reset)?;
                None
            };
            inspect(graph, report, now)
        })();
        if result.is_err() {
            index.0 = None;
            self.inner.reclamation_changes.invalidate();
        }
        result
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
        let Some(mut claim) = self.inner.claim_evictions(mutation, roots)? else {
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
                EvictionTarget::Result(id) => (
                    self.retire_result(&write, id, &mut claim.reclamation)?,
                    UsageRoot::Result(id),
                ),
                EvictionTarget::Tree(id) => (
                    Self::retire_tree(&write, id, &mut claim.reclamation)?.map(|bytes| (bytes, 0)),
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
