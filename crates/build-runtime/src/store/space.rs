//! Shared resident-cache accounting, admission, and restart-safe reuse policy.
//! Retained content is metered in allocated filesystem blocks. Staging
//! reservations are prospective capacity, not stored content measurements.
use std::{
    collections::{BTreeMap, BTreeSet, BinaryHeap},
    io::{self, Read},
    sync::{
        Arc, OnceLock, TryLockError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, ensure};

use redb::{
    ReadOnlyMultimapTable, ReadOnlyTable, ReadTransaction, ReadableDatabase, ReadableMultimapTable,
    ReadableTable,
};
use serde::{Deserialize, Serialize};

use super::{
    BLOB_ROOTS, Eviction, Inner, NativeStore, PACKAGES, RESULT_ACTIONS, RESULTS, TREE_PACKAGES,
    TREES, encoding, packages::PackageRecord, persist_usage,
};
use crate::{
    ActionKey, BlobRef, ContentId, ResultId, ResultManifest, SpacePolicy, TreeId, TreeManifest,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Root {
    Action(ActionKey),
    Result(ResultId),
    Tree(TreeId),
}

/// Reuse belongs to immutable content, not to one of its action aliases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum UsageRoot {
    Result(ResultId),
    Tree(TreeId),
}

impl UsageRoot {
    pub(super) fn key(self) -> [u8; 33] {
        let mut out = [0; 33];
        match self {
            Self::Result(id) => out[1..].copy_from_slice(&id.0),
            Self::Tree(id) => {
                out[0] = 1;
                out[1..].copy_from_slice(&id.0);
            }
        }
        out
    }

    pub(super) fn from_key(key: [u8; 33]) -> Result<Self> {
        let mut digest = [0; 32];
        digest.copy_from_slice(&key[1..]);
        match key[0] {
            0 => Ok(Self::Result(ResultId(digest))),
            1 => Ok(Self::Tree(TreeId(digest))),
            _ => Err(anyhow!("invalid native usage root type")),
        }
    }
}

/// Identity of a root removed by committed space reclamation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvictionTarget {
    Result(ResultId),
    Tree(TreeId),
}

/// A committed root removal, not a claim that every referenced blob was deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvictionObservation {
    pub target: EvictionTarget,
    pub unreferenced_logical_bytes: u64,
    pub action_aliases: u64,
}

impl EvictionTarget {
    #[cfg(test)]
    const fn root(self) -> UsageRoot {
        match self {
            Self::Result(id) => UsageRoot::Result(id),
            Self::Tree(id) => UsageRoot::Tree(id),
        }
    }

    fn evict(self, store: &NativeStore) -> Result<(Eviction, u64)> {
        match self {
            Self::Result(result) => store.evict_result(result),
            Self::Tree(id) => Ok((store.evict_tree(id)?, 0)),
        }
    }
}

pub(super) fn result_has_pinned_alias(
    pins: &super::Pins,
    aliases: redb::MultimapValue<'_, &[u8; 32]>,
) -> Result<bool> {
    for alias in aliases {
        if pins.actions.contains_key(&ActionKey(*alias?.value())) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Usage is buffered in memory and checkpointed in a single transaction.
/// Last access uses wall time only for eviction heuristics, never identity.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct UsageRecord {
    hits: u64,
    last_used_ms: u64,
}

fn now_ms() -> u64 {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(elapsed).unwrap_or(u64::MAX)
}

#[derive(Debug, Default, Clone, Copy)]
struct SpaceCharges {
    // Outstanding writes, before their physical allocation is known.
    forecast: u64,
    // Verified files on disk, including groups awaiting resident admission.
    staged: u64,
    // Verified allocation promised to a publication.
    admitted: u64,
}

#[derive(Default, Clone, Copy)]
struct SpaceDemand {
    forecast: u64,
    resident: u64,
}

#[derive(Default)]
pub(super) struct SpaceState {
    charges: SpaceCharges,
    waiting: SpaceDemand,
}

#[derive(Default)]
pub(super) struct SpaceReleases {
    forecast: AtomicU64,
    staged: AtomicU64,
    admitted: AtomicU64,
}

impl SpaceReleases {
    fn apply(&self, charges: &mut SpaceCharges) -> Result<()> {
        // Drop publishes admitted before staged; observe staged first so a
        // released staged inode cannot leave an admitted charge behind.
        for (total, released) in [
            (&mut charges.staged, &self.staged),
            (&mut charges.admitted, &self.admitted),
            (&mut charges.forecast, &self.forecast),
        ] {
            *total = total
                .checked_sub(released.swap(0, Ordering::AcqRel))
                .context("native space charge underflow")?;
        }
        Ok(())
    }
}

const IDLE_MAINTENANCE: Duration = Duration::from_secs(1);
const URGENT_MAINTENANCE: Duration = Duration::from_millis(50);

// Increase the pass rate continuously as the soft-to-hard buffer is
// consumed, without changing either watermark or the bound on each pass.
fn pressure_delay(deficit: u64, buffer: u64) -> Duration {
    if deficit == 0 {
        return IDLE_MAINTENANCE;
    }
    if deficit >= buffer {
        return URGENT_MAINTENANCE;
    }
    let idle = IDLE_MAINTENANCE.as_millis();
    let urgent = URGENT_MAINTENANCE.as_millis();
    let remaining = u128::from(buffer - deficit);
    let millis = urgent + (idle - urgent) * remaining / u128::from(buffer);
    // Both endpoints are at most 1000 ms, and interpolation is convex.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "interpolated milliseconds are bounded by the idle duration"
    )]
    let millis = millis as u64;
    Duration::from_millis(millis)
}

/// Result of a bounded physical-space and resident-content maintenance pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceReport {
    pub available_bytes: u64,
    /// Verified allocation reserved for publication.
    pub reserved_bytes: u64,
    /// Outstanding unverified write forecast, not cache occupancy.
    pub forecast_bytes: u64,
    /// Verified staging allocation, including unadmitted transfers.
    pub staged_bytes: u64,
    /// Allocated live and pending-GC content; excludes staging forecasts.
    pub resident_bytes: u64,
    pub evicted_roots: usize,
    /// Both physical free space and resident-budget admission are satisfied.
    pub minimum_satisfied: bool,
    /// The proactive retention and observed admission demand are satisfied.
    pub target_satisfied: bool,
    /// Wait before another bounded pass; stalled reclamation backs off.
    pub next_pass_after: Duration,
}

/// Read-only filesystem and staging-budget observation. Physical free space
/// and resident inode allocations differ because of metadata, scratch,
/// snapshots and shared extents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceStatus {
    pub available_bytes: u64,
    /// None for unmanaged stores or while an admission/eviction pass owns the lock.
    pub reserved_bytes: Option<u64>,
    pub forecast_bytes: Option<u64>,
    pub staged_bytes: Option<u64>,
    pub policy: Option<SpacePolicy>,
}

impl NativeStore {
    pub(super) fn staging_limit(&self, policy: SpacePolicy) -> Result<u64> {
        let stat = rustix::fs::statvfs(&self.inner.root)?;
        let capacity = stat
            .f_blocks
            .checked_mul(stat.f_frsize)
            .context("filesystem capacity overflow")?;
        Ok(capacity.saturating_sub(policy.min_available_bytes))
    }

    /// Open a store with a managed resident budget and filesystem admission.
    /// A different CAS epoch invalidates all prior cached data; a result identity
    /// epoch change retires only result lookup state and unreferenced output blobs.
    ///
    /// # Errors
    /// Returns an error for invalid policy or storage initialization failure.
    pub fn open_managed(
        epoch: u64,
        root: &std::path::Path,
        index_directory: &std::path::Path,
        policy: SpacePolicy,
    ) -> Result<Self> {
        policy.validate()?;
        Self::open_inner(
            root,
            index_directory,
            Some((policy, epoch)),
            crate::RESULT_EPOCH,
        )
    }

    fn available_bytes(&self) -> Result<u64> {
        let stat = rustix::fs::statvfs(&self.inner.root)?;
        stat.f_bavail
            .checked_mul(stat.f_frsize)
            .context("available filesystem size overflow")
    }

    /// Preserve the managed filesystem's emergency headroom during compiler
    /// preparation and execution. Private writable views and compiler output
    /// are allocated outside staging admission but share the CAS quota.
    #[cfg(target_os = "linux")]
    pub(crate) fn check_execution_space(&self) -> Result<()> {
        if let Some(policy) = self.inner.space_policy {
            let available = self.available_bytes()?;
            if available < policy.target_available_bytes {
                self.inner.space_wakeup.notify_one();
            }
            ensure!(
                available >= policy.min_available_bytes,
                "native execution filesystem pressure: {available} bytes available, {} required",
                policy.min_available_bytes
            );
        }
        Ok(())
    }

    /// Observe free filesystem space and pending staging reservations without
    /// running reclamation or waiting behind a reclaiming admission.
    ///
    /// # Errors
    /// Returns an error for a failed filesystem query or poisoned lock.
    pub fn space_status(&self) -> Result<SpaceStatus> {
        let charges = if self.inner.space_policy.is_some() {
            match self.inner.space.try_lock() {
                Ok(mut state) => {
                    self.inner.space_released.apply(&mut state.charges)?;
                    Some(state.charges)
                }
                Err(TryLockError::WouldBlock) => None,
                Err(TryLockError::Poisoned(_)) => {
                    return Err(anyhow!("native space lock poisoned"));
                }
            }
        } else {
            None
        };
        Ok(SpaceStatus {
            available_bytes: self.available_bytes()?,
            reserved_bytes: charges.map(|value| value.admitted),
            forecast_bytes: charges.map(|value| value.forecast),
            staged_bytes: charges.map(|value| value.staged),
            policy: self.inner.space_policy,
        })
    }

    pub(super) fn resident_bytes(&self) -> Result<u64> {
        let read = self.inner.db.begin_read()?;
        super::allocation::totals(&read)?.resident()
    }

    /// Reserve space before starting work whose output will enter this CAS.
    /// The budget transfers directly into staged blobs without a second charge.
    /// # Errors
    /// Returns an error if the managed store cannot admit the reservation.
    pub fn reserve_staging(&self, bytes: u64) -> Result<StageBudget> {
        let mut budget = StageBudget::new(self);
        budget.grow_to(bytes)?;
        Ok(budget)
    }

    /// Build a bounded residency summary from a consistent live-blob index snapshot.
    /// # Errors
    /// Returns an error for index failure.
    pub fn blob_residency(&self) -> Result<Option<crate::BlobResidency>> {
        use redb::ReadableTableMetadata;
        let read = self.inner.db.begin_read()?;
        let blobs = read.open_table(super::BLOBS)?;
        let Some(mut summary) = crate::BlobResidency::for_count(blobs.len()?) else {
            return Ok(None);
        };
        for entry in blobs.iter()? {
            let (id, _) = entry?;
            summary.insert(ContentId(*id.value()));
        }
        Ok(Some(summary))
    }

    /// Credit a proven access only if the corresponding immutable root is
    /// still indexed. A result can be served entirely from another root's
    /// blobs (or from pending GC); that does not create an unowned score.
    pub(crate) fn record_owner_usage(&self, object: crate::wire::OwnerObjectId) -> Result<()> {
        let root = match object {
            crate::wire::OwnerObjectId::Result(id) => UsageRoot::Result(id),
            crate::wire::OwnerObjectId::Tree(id) => UsageRoot::Tree(id),
            // Package lookup already credits its exact indexed tree.
            crate::wire::OwnerObjectId::Package(_) => return Ok(()),
        };
        self.record_indexed_usage(root)
    }

    pub(super) fn record_indexed_usage(&self, root: UsageRoot) -> Result<()> {
        let mut pins = self.inner.lock_pins()?;
        // A known score belongs to a committed root; retirement removes
        // the score under this same lock after the index transaction.
        // This fast path avoids a database read on ordinary reuse.
        if pins.usage.contains_key(&root) {
            pins.touch(root);
            return Ok(());
        }
        let read = self.inner.db.begin_read()?;
        let exists = match root {
            UsageRoot::Result(id) => read.open_table(RESULTS)?.get(&id.0)?.is_some(),
            UsageRoot::Tree(id) => read.open_table(TREES)?.get(&id.0)?.is_some(),
        };
        if exists {
            pins.touch(root);
        }
        drop(pins);
        Ok(())
    }

    /// Persist only dirty usage records in one bounded write transaction,
    /// avoiding synchronous database writes on cache hits.
    /// # Errors
    /// Returns an error if the usage index is unavailable.
    pub fn checkpoint_usage(&self) -> Result<()> {
        let _mutation = self.inner.lock_mutations()?;
        self.checkpoint_usage_locked(false)
    }

    fn checkpoint_usage_locked(&self, only_due: bool) -> Result<()> {
        // Mutation exclusion prevents eviction from removing these roots
        // while their checkpoint is in progress. Readers may still touch
        // them; keep any newer usage dirty for the next checkpoint.
        let records = {
            let pins = self.inner.lock_pins()?;
            if only_due && !pins.usage_checkpoint_due() {
                return Ok(());
            }
            pins.usage_snapshot()
        };
        if !records.is_empty() {
            persist_usage(&self.inner.db, &records)?;
            self.inner.lock_pins()?.finish_usage_checkpoint(&records);
        }
        Ok(())
    }

    fn checkpoint_usage_if_due(&self) -> Result<()> {
        if !self.inner.lock_pins()?.usage_checkpoint_due() {
            return Ok(());
        }
        // Maintenance is opportunistic. A concurrent publication or
        // checkpoint can finish before the next maintenance pass.
        match self.inner.mutations.try_lock() {
            Ok(_mutation) => self.checkpoint_usage_locked(true),
            Err(TryLockError::WouldBlock) => Ok(()),
            Err(TryLockError::Poisoned(_)) => Err(anyhow!("native store mutation lock poisoned")),
        }
    }

    /// Wait between bounded maintenance passes. An admission or execution
    /// consuming the ready buffer can wake an otherwise idle pass immediately.
    /// If reclaiming is stalled (for example all roots are pinned), ignore
    /// further wakeups until the next regular observation.
    pub async fn wait_for_space_maintenance(&self, previous: Option<SpaceReport>) {
        let delay = previous.map_or(IDLE_MAINTENANCE, |report| report.next_pass_after);
        if previous.is_some_and(|report| report.target_satisfied) {
            let _ = tokio::time::timeout(delay, self.inner.space_wakeup.notified()).await;
        } else {
            tokio::time::sleep(delay).await;
        }
    }

    /// Reclaim queued garbage before considering eviction. Keep leases intact
    /// and recheck filesystem allocation after each bounded GC pass.
    ///
    /// # Errors
    /// Returns an error for filesystem, index or synchronization failure.
    pub fn maintain_space(&self) -> Result<Option<SpaceReport>> {
        self.maintain_space_observed(|_| {})
    }

    /// Observe committed root removals before garbage collection. The callback
    /// runs with the maintenance pass reserved, but without the mutation lock.
    /// Keep it nonblocking and do not call maintenance recursively.
    ///
    /// # Errors
    /// Returns an error for filesystem, index or synchronization failure.
    pub fn maintain_space_observed(
        &self,
        observe_eviction: impl FnMut(EvictionObservation),
    ) -> Result<Option<SpaceReport>> {
        let _maintenance = match self.inner.space_maintenance.try_lock() {
            Ok(lock) => lock,
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Poisoned(_)) => {
                return Err(anyhow!("native maintenance lock poisoned"));
            }
        };
        self.reconcile_allocations(4096)?;
        self.inner.checkpoint_integrity(true)?;
        #[cfg(target_os = "linux")]
        self.reclaim_retired_incremental(
            self.inner
                .space_policy
                .map_or(256, |policy| policy.max_evictions_per_pass),
        )?;
        let Some(policy) = self.inner.space_policy else {
            return Ok(None);
        };
        self.checkpoint_usage_if_due()?;
        let incoming = {
            let mut state = self
                .inner
                .space
                .lock()
                .map_err(|_| anyhow!("native space lock poisoned"))?;
            self.inner.space_released.apply(&mut state.charges)?;
            let incoming = std::mem::take(&mut state.waiting);
            drop(state);
            incoming
        };
        self.reclaim(
            policy,
            || {
                let mut state = self
                    .inner
                    .space
                    .lock()
                    .map_err(|_| anyhow!("native space lock poisoned"))?;
                self.inner.space_released.apply(&mut state.charges)?;
                Ok(state.charges)
            },
            incoming,
            || self.available_bytes(),
            observe_eviction,
        )
        .map(Some)
    }

    fn reclaim(
        &self,
        policy: SpacePolicy,
        mut reservations: impl FnMut() -> Result<SpaceCharges>,
        incoming: SpaceDemand,
        mut available: impl FnMut() -> Result<u64>,
        mut observe_eviction: impl FnMut(EvictionObservation),
    ) -> Result<SpaceReport> {
        // A forecast consumes filesystem headroom only. A verified,
        // admitted publication consumes resident headroom only: its staging
        // files already occupy filesystem blocks.
        let staging_limit = self.staging_limit(policy)?;
        let resident_target = policy.target_resident_bytes.map_or(u64::MAX, |target| {
            target.min(policy.resident_limit().saturating_sub(incoming.resident))
        });
        let available_target = policy
            .target_available_bytes
            .max(policy.min_available_bytes.saturating_add(incoming.forecast));
        let mut progress = self.collect_garbage(policy.gc_batch)?.blobs != 0;
        let mut observe = || -> Result<(u64, u64, SpaceCharges)> {
            let charges = reservations()?;
            Ok((available()?, self.resident_bytes()?, charges))
        };
        let needs_reclaim = |free: u64, resident: u64, charges: SpaceCharges| -> Result<bool> {
            Ok(
                (charges.forecast <= staging_limit.saturating_sub(incoming.forecast)
                    && free.saturating_sub(charges.forecast) < available_target)
                    || (charges.admitted
                        <= policy.resident_limit().saturating_sub(incoming.resident)
                        && self.confirmed_resident(resident)?.saturating_add(
                            if self.inner.allocation_policy.deferred() {
                                0
                            } else {
                                charges.admitted
                            },
                        ) > resident_target),
            )
        };
        let (mut free, mut resident, mut charges) = observe()?;
        let mut evicted_roots = 0;
        if needs_reclaim(free, resident, charges)? {
            #[cfg(target_os = "linux")]
            self.drop_idle_views(None)?;
            let candidates = self.eviction_candidates(policy.max_evictions_per_pass)?;
            let previous_free = free;
            (free, resident, charges) = observe()?;
            progress |= free > previous_free;
            for candidate in candidates {
                if !needs_reclaim(free, resident, charges)? {
                    break;
                }
                if let (
                    Eviction::Removed {
                        unreferenced_logical_bytes,
                    },
                    action_aliases,
                ) = candidate.evict(self)?
                {
                    observe_eviction(EvictionObservation {
                        target: candidate,
                        unreferenced_logical_bytes,
                        action_aliases,
                    });
                    evicted_roots += 1;
                    progress = true;
                    self.collect_garbage(policy.gc_batch)?;
                }
                (free, resident, charges) = observe()?;
            }
        }
        let net_available = free.saturating_sub(charges.forecast);
        let projected_resident = resident.saturating_add(charges.admitted);
        let physical_deficit = available_target.saturating_sub(net_available);
        let resident_deficit = projected_resident.saturating_sub(resident_target);
        let target_satisfied = physical_deficit == 0 && resident_deficit == 0;
        let next_pass_after = if progress {
            pressure_delay(
                physical_deficit,
                available_target.saturating_sub(policy.min_available_bytes),
            )
            .min(pressure_delay(
                resident_deficit,
                policy.resident_limit().saturating_sub(resident_target),
            ))
        } else {
            IDLE_MAINTENANCE
        };
        Ok(SpaceReport {
            available_bytes: free,
            reserved_bytes: charges.admitted,
            forecast_bytes: charges.forecast,
            staged_bytes: charges.staged,
            resident_bytes: resident,
            evicted_roots,
            minimum_satisfied: net_available >= policy.min_available_bytes
                && projected_resident <= policy.resident_limit(),
            target_satisfied,
            next_pass_after,
        })
    }

    fn reclaimable_potential(
        blobs: &BTreeMap<ContentId, u64>,
        disappearing: &BTreeSet<[u8; 32]>,
        pinned_blobs: &BTreeSet<ContentId>,
        owners: &ReadOnlyMultimapTable<&[u8; 32], &[u8; 32]>,
        allocations: &ReadOnlyTable<&[u8; 32], u64>,
    ) -> Result<u64> {
        if disappearing.is_empty() {
            return Ok(0);
        }
        let mut potential = 0_u64;
        for &id in blobs.keys() {
            if pinned_blobs.contains(&id) {
                continue;
            }
            let mut has_owner = false;
            let mut exclusive = true;
            for reference in owners.get(&id.0)? {
                has_owner = true;
                if !disappearing.contains(reference?.value()) {
                    exclusive = false;
                    break;
                }
            }
            ensure!(has_owner, "indexed eviction blob has no reverse reference");
            if exclusive {
                // Allocation is not necessarily exclusive physical pool usage
                // (e.g. snapshots and reflinks). Recheck statvfs after GC.
                let bytes = allocations
                    .get(&id.0)?
                    .context("missing indexed allocation")?
                    .value();
                potential = potential
                    .checked_add(bytes)
                    .context("estimated reclaimable bytes overflow")?;
            }
        }
        Ok(potential)
    }

    fn eviction_candidates(&self, limit: usize) -> Result<Vec<EvictionTarget>> {
        // Ranking is advisory: one committed reverse-index snapshot, while
        // actual eviction still revalidates the action generation and pins.
        if limit == 0 {
            return Ok(Vec::new());
        }
        let read = self.inner.db.begin_read()?;
        let mut scan = EvictionScan {
            store: self,
            owners: read.open_multimap_table(BLOB_ROOTS)?,
            allocations: super::allocation::allocated(&read)?,
            observed: now_ms(),
            limit,
            candidates: BinaryHeap::new(),
        };
        scan.results(&read)?;
        scan.trees(&read)?;
        Ok(scan
            .candidates
            .into_sorted_vec()
            .into_iter()
            .map(|(_, target)| target)
            .collect())
    }
}

/// Rank whole immutable results and trees by their reclaimable allocation.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct EvictionScore {
    no_reclaim: bool,
    non_advisory: bool,
    utility_per_byte: u128,
    potential: std::cmp::Reverse<u64>,
    last_used: u64,
}

struct EvictionScan<'a> {
    store: &'a NativeStore,
    owners: ReadOnlyMultimapTable<&'static [u8; 32], &'static [u8; 32]>,
    allocations: ReadOnlyTable<&'static [u8; 32], u64>,
    observed: u64,
    limit: usize,
    candidates: BinaryHeap<(EvictionScore, EvictionTarget)>,
}

impl EvictionScan<'_> {
    fn score(
        &self,
        root: UsageRoot,
        blobs: &BTreeMap<ContentId, u64>,
        disappearing: &BTreeSet<[u8; 32]>,
    ) -> Result<EvictionScore> {
        // Release pins before consulting the immutable allocation snapshot.
        let pins = self.store.inner.lock_pins()?;
        let usage = pins.usage.get(&root).copied();
        let pinned_blobs = if disappearing.is_empty() {
            BTreeSet::new()
        } else {
            blobs
                .keys()
                .filter(|id| pins.blobs.contains_key(*id))
                .copied()
                .collect()
        };
        drop(pins);
        let total_bytes = blobs.values().try_fold(0_u64, |sum, &size| {
            sum.checked_add(size)
                .context("eviction root bytes overflow")
        })?;
        let potential = NativeStore::reclaimable_potential(
            blobs,
            disappearing,
            &pinned_blobs,
            &self.owners,
            &self.allocations,
        )?;
        Ok(EvictionScore {
            no_reclaim: potential == 0,
            non_advisory: true,
            utility_per_byte: u128::from(reuse_utility(usage.as_ref(), total_bytes, self.observed))
                .saturating_mul(1 << 20)
                / u128::from(potential.max(1)),
            potential: std::cmp::Reverse(potential),
            last_used: usage.map_or(0, |record| record.last_used_ms),
        })
    }

    fn consider(&mut self, score: EvictionScore, candidate: EvictionTarget) {
        // Bound memory to K candidates even when the backing index is huge.
        let rank = (score, candidate);
        if self.candidates.len() < self.limit {
            self.candidates.push(rank);
        } else if self.candidates.peek().is_some_and(|worst| rank < *worst) {
            self.candidates.pop();
            self.candidates.push(rank);
        }
    }

    fn results(&mut self, read: &ReadTransaction) -> Result<()> {
        let results = read.open_table(RESULTS)?;
        let result_actions = read.open_multimap_table(RESULT_ACTIONS)?;
        for entry in results.iter()? {
            let (id, value) = entry?;
            let result = ResultId(*id.value());
            let aliases = result_actions.get(&result.0)?;
            ensure!(!aliases.is_empty(), "missing native result alias");
            let pins = self.store.inner.lock_pins()?;
            let pinned = result_has_pinned_alias(&pins, aliases)?;
            drop(pins);
            if pinned {
                continue;
            }
            let manifest: ResultManifest = encoding().decode(value.value())?;
            let score = self.score(
                UsageRoot::Result(result),
                &manifest.blobs()?,
                &BTreeSet::from([result.0]),
            )?;
            self.consider(score, EvictionTarget::Result(result));
        }
        Ok(())
    }

    fn trees(&mut self, read: &ReadTransaction) -> Result<()> {
        let trees = read.open_table(TREES)?;
        let tree_packages = read.open_multimap_table(TREE_PACKAGES)?;
        let packages = read.open_table(PACKAGES)?;
        #[cfg(target_os = "linux")]
        let incremental = read.open_multimap_table(super::incremental::TREE_FAMILIES)?;
        for entry in trees.iter()? {
            let (id, value) = entry?;
            let id = TreeId(*id.value());
            if self.store.inner.lock_pins()?.trees.contains_key(&id) {
                continue;
            }
            let manifest: TreeManifest = encoding().decode(value.value())?;
            let mut blobs = manifest.blobs()?;
            let mut disappearing = BTreeSet::from([id.0]);
            for package in tree_packages.get(&id.0)? {
                let package = *package?.value();
                let record = packages
                    .get(&package)?
                    .context("missing native eviction package")?;
                let record: PackageRecord = encoding().decode(record.value())?;
                ensure!(record.tree == id, "inconsistent native package tree");
                disappearing.insert(package);
                if let Some(BlobRef { id, size }) = record.archive
                    && let Some(previous) = blobs.insert(id, size)
                {
                    ensure!(previous == size, "inconsistent archive content size");
                }
            }
            let score = self.score(UsageRoot::Tree(id), &blobs, &disappearing)?;
            #[cfg(target_os = "linux")]
            let score = EvictionScore {
                non_advisory: !tree_packages.get(&id.0)?.is_empty()
                    || incremental.get(&id.0)?.is_empty(),
                ..score
            };
            self.consider(score, EvictionTarget::Tree(id));
        }
        Ok(())
    }
}

/// Higher scores mean more expected reuse benefit. Logarithmic hit and
/// transport-size weights prevent an old, very popular artifact from becoming
/// immortal; idle age eventually dominates. Zero-byte roots cannot release
/// blob space and are evicted only after all useful candidates.
fn reuse_utility(usage: Option<&UsageRecord>, bytes: u64, now: u64) -> u64 {
    if bytes == 0 {
        return u64::MAX;
    }
    let usage = usage.copied().unwrap_or_default();
    let frequency = u64::from(usage.hits.max(1).ilog2()) + 1;
    let size_mib = bytes.div_ceil(1 << 20);
    let transfer_cost = u64::from(size_mib.ilog2()) + 1;
    let idle_hours = now.saturating_sub(usage.last_used_ms) / 3_600_000;
    frequency
        .saturating_mul(transfer_cost)
        .saturating_mul(1 << 16)
        / idle_hours.saturating_add(1)
}

impl super::Pins {
    fn usage_checkpoint_due(&self) -> bool {
        const INTERVAL: Duration = Duration::from_secs(60);
        !self.dirty_usage.is_empty()
            && self
                .last_usage_checkpoint
                .is_none_or(|last| last.elapsed() >= INTERVAL)
    }

    pub(super) fn usage_snapshot(&self) -> Vec<(UsageRoot, UsageRecord)> {
        self.dirty_usage
            .iter()
            .filter_map(|root| self.usage.get(root).map(|record| (*root, *record)))
            .collect()
    }

    fn finish_usage_checkpoint(&mut self, records: &[(UsageRoot, UsageRecord)]) {
        for (root, record) in records {
            if self.usage.get(root) == Some(record) {
                self.dirty_usage.remove(root);
            }
        }
        self.last_usage_checkpoint = Some(super::Instant::now());
    }

    pub(super) fn forget_usage(&mut self, root: UsageRoot) {
        self.usage.remove(&root);
        self.dirty_usage.remove(&root);
    }

    pub(super) fn touch(&mut self, root: UsageRoot) {
        let record = self.usage.entry(root).or_default();
        record.hits = record.hits.saturating_add(1);
        record.last_used_ms = now_ms();
        self.dirty_usage.insert(root);
    }
}

/// Prospective physical write capacity. This is intentionally independent of
/// the resident allocation limit; verified files are charged only after fsync.
pub struct StageBudget {
    store: NativeStore,
    reserved: u64,
}

struct ReservingReader<'a, R> {
    source: R,
    budget: &'a mut StageBudget,
    seen: u64,
    bounded: bool,
}
impl<R: Read> Read for ReservingReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.source.read(buffer)?;
        let next = self
            .seen
            .checked_add(count as u64)
            .ok_or_else(|| io::Error::other("native stage size overflow"))?;
        if !self.bounded {
            self.budget
                .grow_for_blob(next, crate::BlobEncoding::ZstdChunks)
                .map_err(io::Error::other)?;
        }
        self.seen = next;
        Ok(count)
    }
}

#[derive(Debug)]
pub struct StageSpaceExhausted {
    requested: u64,
    reserved: u64,
    resident: u64,
    available: u64,
    limit: u64,
    evicted: usize,
}

#[derive(Debug)]
pub struct StageSpaceTooLarge {
    requested: u64,
    limit: u64,
}

impl std::fmt::Display for StageSpaceTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "native staging request {} exceeds space capacity {}",
            self.requested, self.limit
        )
    }
}

impl std::error::Error for StageSpaceTooLarge {}

impl std::fmt::Display for StageSpaceExhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "native CAS pressure: requested={}, reserved={}, projected_resident={}, available={}, limit={}, evicted_roots={}",
            self.requested, self.reserved, self.resident, self.available, self.limit, self.evicted
        )
    }
}

impl std::error::Error for StageSpaceExhausted {}

impl StageBudget {
    pub(super) fn new(store: &NativeStore) -> Self {
        Self {
            store: store.clone(),
            reserved: 0,
        }
    }

    // Reserve capacity before writing the header, and grow the reservation
    // as unbounded generated content arrives. The budget owns its store.
    fn encode_compressed(
        &mut self,
        reader: impl std::io::Read,
        bound: Option<u64>,
    ) -> Result<(tempfile::NamedTempFile, BlobRef)> {
        self.grow_for_blob(bound.unwrap_or(0), crate::BlobEncoding::ZstdChunks)?;
        let mut file = tempfile::NamedTempFile::new_in(self.store.root().join("staging"))?;
        let reference = crate::encode_native_blob(
            ReservingReader {
                source: reader,
                budget: self,
                seen: 0,
                bounded: bound.is_some(),
            },
            file.as_file_mut(),
            bound,
        )?;
        Ok((file, reference))
    }

    pub(crate) fn stage_compressed(
        mut self,
        reader: impl std::io::Read,
        bound: Option<u64>,
    ) -> Result<super::StagedBlob> {
        use std::os::unix::fs::PermissionsExt as _;
        let (file, reference) = self.encode_compressed(reader, bound)?;
        let (file, path) = file.into_parts();
        file.set_permissions(std::fs::Permissions::from_mode(0o400))?;
        file.sync_all()?;
        self.admit_verified_file(&file, path, reference, crate::BlobEncoding::ZstdChunks)
    }

    // Standalone generated content and verified original archives share the
    // same physical accounting and resident admission, after durability.
    pub(super) fn admit_verified_file(
        self,
        file: &std::fs::File,
        path: tempfile::TempPath,
        reference: BlobRef,
        encoding: crate::BlobEncoding,
    ) -> Result<super::StagedBlob> {
        let store = self.store.clone();
        let metadata = file.metadata()?;
        let allocation = store.inner.allocation_policy.stage(&metadata)?;
        let reservation = self.finish_verified(allocation.bytes())?;
        let mut stage = super::StagedBlob {
            path,
            metadata,
            allocation,
            reference,
            encoding,
            owner: Arc::clone(&store.inner),
            reservation,
        };
        stage.admit_standalone(&store)?;
        Ok(stage)
    }

    /// Stage a verified blob using space already reserved by this budget.
    /// # Errors
    /// Returns an error for insufficient reserved bytes, invalid content or I/O failure.
    pub fn stage_expected(
        &mut self,
        expected: BlobRef,
        reader: impl std::io::Read,
    ) -> Result<super::StagedBlob> {
        let limit = expected
            .size
            .checked_add(1)
            .context("blob length overflow")?;
        let child = self.split(
            self.store
                .staging_forecast(expected.size, crate::BlobEncoding::ZstdChunks)?,
        )?;
        let staged = child.stage_compressed(reader.take(limit), Some(expected.size))?;
        expected.verify(staged.reference())?;
        Ok(staged)
    }

    fn split(&mut self, size: u64) -> Result<Self> {
        ensure!(
            size <= self.reserved,
            "blob exceeds reserved staging headroom"
        );
        self.reserved -= size;
        Ok(Self {
            store: self.store.clone(),
            reserved: size,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn belongs_to(&self, store: &NativeStore) -> bool {
        Arc::ptr_eq(&self.store.inner, &store.inner)
    }

    /// Encode and hash a private compiler output straight into its CAS inode.
    /// Durability is deferred until publication, outside compiler admission.
    /// Returns None when the optional local CAS has insufficient headroom.
    ///
    /// # Errors
    /// Returns an error for failed I/O, encoding, or invalid content.
    #[cfg(target_os = "linux")]
    pub(crate) fn try_stage_capture(
        &mut self,
        size: u64,
        reader: impl std::io::Read,
    ) -> Result<Option<super::CapturedStage>> {
        use std::os::unix::fs::PermissionsExt as _;
        let forecast = self
            .store
            .staging_forecast(size, NativeStore::physical_encoding())?;
        match self.grow_to(forecast) {
            Ok(()) => (),
            Err(error) if error.is::<StageSpaceExhausted>() || error.is::<StageSpaceTooLarge>() => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
        let mut budget = self.split(forecast)?;
        let limit = size.checked_add(1).context("blob length overflow")?;
        let encoding = NativeStore::physical_encoding();
        let (file, reference) = budget.encode_compressed(reader.take(limit), Some(size))?;
        ensure!(
            reference.size == size,
            crate::BlobIntegrityError::Length {
                expected: size,
                actual: reference.size
            }
        );
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o400))?;
        let metadata = file.as_file().metadata()?;
        let allocation = self.store.inner.allocation_policy.stage(&metadata)?;
        let stage = super::StagedBlob {
            path: file.into_temp_path(),
            metadata,
            allocation,
            reference,
            encoding,
            owner: Arc::clone(&self.store.inner),
            reservation: budget.finish_forecast(),
        };
        let file = Arc::new(stage.open_file()?);
        Ok(Some(super::CapturedStage {
            stage,
            file,
            store: self.store.clone(),
        }))
    }

    pub(super) fn grow_for_blob(&mut self, size: u64, encoding: crate::BlobEncoding) -> Result<()> {
        self.grow_to(self.store.staging_forecast(size, encoding)?)
    }

    pub(super) fn grow_to(&mut self, size: u64) -> Result<()> {
        let Some(policy) = self.store.inner.space_policy else {
            self.reserved = self.reserved.max(size);
            return Ok(());
        };
        if self.reserved >= size {
            return Ok(());
        }
        let limit = self.store.staging_limit(policy)?;
        ensure!(
            size <= limit,
            StageSpaceTooLarge {
                requested: size,
                limit
            }
        );
        let extra = size - self.reserved;
        let mut state = self
            .store
            .inner
            .space
            .lock()
            .map_err(|_| anyhow!("native space lock poisoned"))?;
        self.store.inner.space_released.apply(&mut state.charges)?;
        let need = state
            .charges
            .forecast
            .checked_add(extra)
            .context("native write forecast overflow")?;
        let available = self.store.available_bytes()?;
        if available.saturating_sub(need) < policy.min_available_bytes {
            state.waiting.forecast = state.waiting.forecast.max(extra);
            let error = StageSpaceExhausted {
                requested: extra,
                reserved: state.charges.forecast,
                resident: self.store.resident_bytes()?,
                available,
                limit,
                evicted: 0,
            };
            drop(state);
            self.store.inner.space_wakeup.notify_one();
            return Err(error.into());
        }
        state.charges.forecast = need;
        self.reserved = size;
        drop(state);
        if available.saturating_sub(need) < policy.target_available_bytes {
            self.store.inner.space_wakeup.notify_one();
        }
        Ok(())
    }

    /// Transfer the forecast to a shared group of staged files.
    pub(super) fn finish_forecast(mut self) -> StagingReservation {
        let forecast = if self.store.inner.space_policy.is_some() {
            std::mem::take(&mut self.reserved)
        } else {
            0
        };
        StagingReservation {
            charge: Arc::new(StagingCharge {
                inner: Arc::clone(&self.store.inner),
                forecast: AtomicU64::new(forecast),
                staged: AtomicU64::new(0),
                admitted: OnceLock::new(),
            }),
        }
    }

    /// Convert a standalone forecast to a sealed member, before resident admission.
    pub(super) fn finish_verified(self, actual_bytes: u64) -> Result<StagingReservation> {
        let store = self.store.clone();
        let forecast = self.reserved;
        let reservation = self.finish_forecast();
        reservation.reconcile(&store, forecast, actual_bytes)?;
        Ok(reservation)
    }
}

#[derive(Clone)]
pub struct StagingReservation {
    charge: Arc<StagingCharge>,
}

impl StagingReservation {
    /// Replace the forecast for one verified member with its actual disk
    /// allocation. This does not reserve resident space for a partial group.
    pub(super) fn reconcile(
        &self,
        store: &NativeStore,
        forecast: u64,
        allocated: u64,
    ) -> Result<()> {
        self.adjust_staged(store, forecast, 0, allocated)
    }

    pub(super) fn replace_staged(
        &self,
        store: &NativeStore,
        previous: u64,
        actual: u64,
    ) -> Result<()> {
        self.adjust_staged(store, 0, previous, actual)
    }

    // One atomic update for both the per-reservation and aggregate counters.
    // Validate every delta before changing either ledger.
    fn adjust_staged(
        &self,
        store: &NativeStore,
        forecast: u64,
        previous: u64,
        allocated: u64,
    ) -> Result<()> {
        if store.inner.space_policy.is_none() {
            return Ok(());
        }
        ensure!(
            Arc::ptr_eq(&self.charge.inner, &store.inner),
            "foreign staging reservation"
        );
        let mut state = store
            .inner
            .space
            .lock()
            .map_err(|_| anyhow!("native space lock poisoned"))?;
        store.inner.space_released.apply(&mut state.charges)?;
        ensure!(
            self.charge.admitted.get().is_none(),
            "staging group already admitted"
        );
        let remaining = self
            .charge
            .forecast
            .load(Ordering::Relaxed)
            .checked_sub(forecast)
            .context("staging forecast underflow")?;
        let total_forecast = state
            .charges
            .forecast
            .checked_sub(forecast)
            .context("native write forecast underflow")?;
        let replace = |bytes: u64| {
            bytes
                .checked_sub(previous)
                .and_then(|bytes| bytes.checked_add(allocated))
                .context("staged allocation adjustment overflow")
        };
        let staged = replace(self.charge.staged.load(Ordering::Relaxed))?;
        let total_staged = replace(state.charges.staged)?;
        self.charge.forecast.store(remaining, Ordering::Relaxed);
        self.charge.staged.store(staged, Ordering::Relaxed);
        state.charges.forecast = total_forecast;
        state.charges.staged = total_staged;
        drop(state);
        Ok(())
    }

    /// Reserve the whole verified group's physical allocation atomically.
    /// No incomplete transfer can hold a resident reservation while waiting
    /// for the remainder of its own closure.
    pub(super) fn admit(
        &self,
        store: &NativeStore,
        already_present: u64,
        record_pressure: bool,
    ) -> Result<()> {
        self.admit_delta(
            store,
            already_present,
            self.charge.staged.load(Ordering::Relaxed),
            record_pressure,
        )
    }

    /// The caller pins newly resident duplicates before excluding their
    /// staging allocations. A refusal leaves the verified group retryable.
    pub(crate) fn admit_delta(
        &self,
        store: &NativeStore,
        already_present: u64,
        additional: u64,
        record_pressure: bool,
    ) -> Result<()> {
        Self::admit_group(
            store,
            already_present,
            &[(self, additional)],
            record_pressure,
        )
    }

    pub(super) fn is_admitted(&self) -> bool {
        self.charge.admitted.get().is_some()
    }

    // Captured outputs have one write forecast per inode, unlike a wire
    // transfer with a single shared forecast. Both use the same atomic
    // resident admission decision.
    pub(super) fn admit_group(
        store: &NativeStore,
        already_present: u64,
        members: &[(&Self, u64)],
        record_pressure: bool,
    ) -> Result<()> {
        let Some(policy) = store.inner.space_policy else {
            return Ok(());
        };
        let mut state = store
            .inner
            .space
            .lock()
            .map_err(|_| anyhow!("native space lock poisoned"))?;
        store.inner.space_released.apply(&mut state.charges)?;
        let mut seen = BTreeSet::new();
        let mut additional = 0_u64;
        for &(reservation, bytes) in members {
            let charge = &reservation.charge;
            ensure!(
                Arc::ptr_eq(&charge.inner, &store.inner),
                "foreign staging reservation"
            );
            ensure!(
                seen.insert(Arc::as_ptr(charge)),
                "duplicate staging group reservation"
            );
            ensure!(
                charge.forecast.load(Ordering::Relaxed) == 0,
                "cannot admit an incomplete staging group"
            );
            ensure!(
                bytes <= charge.staged.load(Ordering::Relaxed),
                "resident admission exceeds verified staging allocation"
            );
            ensure!(
                charge.admitted.get().is_none(),
                "staging group already admitted"
            );
            additional = additional
                .checked_add(bytes)
                .context("resident reservation overflow")?;
        }
        let limit = policy.resident_limit();
        // Existing content is already resident and protected by the upload
        // lease. It must not be added again to the global reservation.
        let closure = already_present
            .checked_add(additional)
            .context("resident closure overflow")?;
        ensure!(
            additional == 0 || closure <= limit,
            StageSpaceTooLarge {
                requested: closure,
                limit
            }
        );
        let need = state
            .charges
            .admitted
            .checked_add(additional)
            .context("resident reservation overflow")?;
        let resident = store.resident_bytes()?.saturating_add(need);
        if additional != 0 && resident > limit {
            if record_pressure {
                state.waiting.resident = state.waiting.resident.max(additional);
            }
            let error = StageSpaceExhausted {
                requested: additional,
                reserved: state.charges.admitted,
                resident,
                available: store.available_bytes()?,
                limit,
                evicted: 0,
            };
            drop(state);
            if record_pressure {
                store.inner.space_wakeup.notify_one();
            }
            return Err(error.into());
        }
        state.charges.admitted = need;
        for &(reservation, bytes) in members {
            reservation
                .charge
                .admitted
                .set(bytes)
                .map_err(|_| anyhow!("resident admission already recorded"))?;
        }
        drop(state);
        if record_pressure
            && policy
                .target_resident_bytes
                .is_some_and(|target| resident > target)
        {
            store.inner.space_wakeup.notify_one();
        }
        Ok(())
    }
}

struct StagingCharge {
    inner: Arc<Inner>,
    forecast: AtomicU64,
    staged: AtomicU64,
    admitted: OnceLock<u64>,
}

impl Drop for StagingCharge {
    fn drop(&mut self) {
        let staged = *self.staged.get_mut();
        if let Some(&admitted) = self.admitted.get() {
            self.inner
                .space_released
                .admitted
                .fetch_add(admitted, Ordering::Release);
        }
        self.inner
            .space_released
            .staged
            .fetch_add(staged, Ordering::Release);
        self.inner
            .space_released
            .forecast
            .fetch_add(*self.forecast.get_mut(), Ordering::Release);
    }
}

impl Drop for StageBudget {
    fn drop(&mut self) {
        if self.reserved > 0 && self.store.inner.space_policy.is_some() {
            self.store
                .inner
                .space_released
                .forecast
                .fetch_add(self.reserved, Ordering::Release);
        }
    }
}

mod analytics;
pub use analytics::CacheAnalyticsSampler;

#[cfg(test)]
mod tests;
