//! Maintain reclamation candidates from committed ownership and observation deltas.
//! Physical allocation is always counted once; the ranking is a heuristic,
//! not an authorization to retire a leased or changed root.
use std::collections::{BTreeMap, HashSet};
use std::sync::{Mutex, PoisonError};

use anyhow::Result;
use redb::{Database, ReadTransaction, ReadableDatabase, WriteTransaction};

use super::{EvictionObservation, EvictionTarget, Root, UsageRecord, UsageRoot, now_ms};
use crate::{ContentId, store::NativeStore};

mod index;
use index::Graph;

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

    fn subtract(&mut self, other: Self) {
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
    blobs: HashSet<ContentId>,
    roots: HashSet<EvictionTarget>,
}

impl ReclamationChanges {
    pub(in crate::store) fn blob(&mut self, id: ContentId) {
        self.blobs.insert(id);
    }

    pub(in crate::store) fn root(&mut self, root: EvictionTarget) {
        self.roots.insert(root);
    }

    pub(in crate::store) fn oversized(&self) -> bool {
        self.blobs.len().saturating_add(self.roots.len()) > MAX_CHANGES
    }

    fn merge(&mut self, other: Self) {
        self.blobs.extend(other.blobs);
        self.roots.extend(other.roots);
    }

    fn is_empty(&self) -> bool {
        self.blobs.is_empty() && self.roots.is_empty()
    }
}

#[derive(Default)]
pub(in crate::store) struct ReclamationJournal(Mutex<Option<ReclamationChanges>>);

impl ReclamationJournal {
    /// Couple the index commit to the delta handoff. The journal lock is
    /// never held during planning or acquired while holding the hot pin
    /// lock. Unrelated readers do not wait for this transaction.
    pub(in crate::store) fn commit(
        &self,
        write: WriteTransaction,
        changes: ReclamationChanges,
    ) -> Result<()> {
        if changes.is_empty() {
            write.commit()?;
            return Ok(());
        }
        let mut pending = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(error) = write.commit() {
            *pending = None;
            return Err(error.into());
        }
        if let Some(batch) = pending.as_mut() {
            batch.merge(changes);
            if batch.oversized() {
                *pending = None;
            }
        }
        Ok(())
    }

    fn snapshot(&self, db: &Database) -> Result<(ReadTransaction, Option<ReclamationChanges>)> {
        let mut pending = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let read = db.begin_read()?;
        let changes = pending.replace(ReclamationChanges::default());
        Ok((read, changes))
    }

    fn invalidate(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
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
    read: ReadTransaction,
    usage: BTreeMap<UsageRoot, UsageRecord>,
    limit: usize,
    observed: u64,
) -> Result<ReclamationPlan> {
    let mut graph = Graph::load(&read, observed)?;
    graph.observe_all(&usage, &HashSet::new(), &HashSet::new());
    graph.refresh_ranks();
    Ok(graph.select(limit, u64::MAX).report)
}

impl NativeStore {
    #[cfg(test)]
    pub(super) fn plan_evictions(&self, limit: usize) -> Result<EvictionPlan> {
        self.plan_evictions_for(limit, u64::MAX)
    }

    pub(super) fn plan_evictions_for(&self, limit: usize, needed: u64) -> Result<EvictionPlan> {
        let mut index = self
            .inner
            .reclamation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let result = (|| {
            let (read, changes) = self.inner.reclamation_changes.snapshot(&self.inner.db)?;
            let now = now_ms();
            let (graph, touched, reset) = match (index.0.as_mut(), changes) {
                (Some(graph), Some(changes)) => {
                    let touched = graph.sync(&read, changes)?;
                    (graph, touched, false)
                }
                _ => {
                    index.0 = Some(Graph::load(&read, now)?);
                    (
                        index.0.as_mut().expect("installed reclamation graph"),
                        ReclamationChanges::default(),
                        true,
                    )
                }
            };
            drop(read);
            graph.observe_live(self, touched, reset)?;
            graph.rebase(now);
            graph.refresh_ranks();
            Ok(graph.select(limit, needed))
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
