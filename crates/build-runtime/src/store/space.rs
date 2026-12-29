//! Shared resident-cache accounting, admission, and restart-safe reuse policy.
//! Retained content is metered in allocated filesystem blocks. Staging
//! reservations are prospective capacity, not stored content measurements.
use std::{
    collections::BTreeSet,
    io::{self, Read},
    sync::{
        Arc, OnceLock, TryLockError, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, ensure};

use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};
use serde::{Deserialize, Serialize};

#[cfg(test)]
use super::{Eviction, encoding};
use super::{Inner, NativeStore, RESULTS, TREES, persist_usage};
use crate::{ActionKey, BlobRef, ContentId, ResultId, SpacePolicy, TreeId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Root {
    Action(ActionKey),
    Result(ResultId),
    Tree(TreeId),
}

/// Distinct sources of content-level reuse evidence. Delivery means an
/// authorized source open, including replication, not a completed transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum DemandKind {
    Input,
    Delivery,
}

impl DemandKind {
    pub(super) const ALL: [Self; 2] = [Self::Input, Self::Delivery];

    pub(super) const fn table(
        self,
    ) -> redb::TableDefinition<'static, &'static [u8; 32], &'static [u8]> {
        match self {
            Self::Input => super::BLOB_DEMAND,
            Self::Delivery => super::BLOB_DELIVERY,
        }
    }
}

/// Root accesses and distinct content demand share batched persistence,
/// but their populations and observation semantics remain separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum UsageRoot {
    Result(ResultId),
    Tree(TreeId),
    Blob(ContentId, DemandKind),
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
            Self::Blob(id, kind) => {
                out[0] = match kind {
                    DemandKind::Input => 2,
                    DemandKind::Delivery => 3,
                };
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    const fn root(self) -> UsageRoot {
        match self {
            Self::Result(id) => UsageRoot::Result(id),
            Self::Tree(id) => UsageRoot::Tree(id),
        }
    }

    #[cfg(test)]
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
    pub(super) last_used_ms: u64,
    // These observations are checkpointed in the advisory retention table,
    // preserving the existing root/demand record encoding.
    #[serde(skip)]
    pub(super) recent_hits_q16: u64,
    #[serde(skip)]
    pub(super) regeneration_ms: u64,
    // Root counters retain their existing two-field representation. Blob
    // demand stores the activation generation explicitly in its own table.
    #[serde(skip)]
    pub(super) demand_generation: u64,
    // Success is checkpointed into the bounded witness, not a second unbounded history.
    #[serde(skip)]
    pub(super) successful_at_ms: Option<u64>,
    #[serde(skip)]
    pub(super) first_observed_at_ms: Option<u64>,
}

pub(super) fn now_ms() -> u64 {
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
    last_regret: Option<super::EvictionRegret>,
    writes: Vec<Weak<WriteForecast>>,
    next_write_sweep: usize,
}

/// The reservation still owns its full bound until sealing. Under physical
/// pressure, subtract only blocks already allocated to this private inode.
/// No per-chunk accounting or additional long-lived file descriptors.
pub(super) struct WriteForecast {
    path: std::path::PathBuf,
    reserved: AtomicU64,
}

impl SpaceState {
    fn register_write(&mut self, write: &Arc<WriteForecast>) {
        if self.writes.len() >= self.next_write_sweep {
            self.writes.retain(|entry| entry.strong_count() != 0);
            self.next_write_sweep = self.writes.len().saturating_mul(2).max(64);
        }
        self.writes.push(Arc::downgrade(write));
    }

    fn observe_writes(
        &mut self,
        store: &NativeStore,
        available: u64,
        need: u64,
        target: u64,
    ) -> Result<(u64, u64)> {
        if available.saturating_sub(need) >= target || self.writes.is_empty() {
            return Ok((available, 0));
        }
        let mut files = Vec::new();
        let mut allocated = 0u64;
        self.writes.retain(|entry| entry.strong_count() != 0);
        for entry in &self.writes {
            let Some(write) = entry.upgrade() else {
                continue;
            };
            let reserved = write.reserved.load(Ordering::Relaxed);
            if reserved == 0 {
                continue;
            }
            // Hold the inode until the free-space sample, even if a failed
            // producer concurrently unlinks its temporary pathname.
            let Ok(file) = rustix::fs::open(
                &write.path,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            ) else {
                continue;
            };
            let file = std::fs::File::from(file);
            let Ok(metadata) = file.metadata() else {
                continue;
            };
            if !metadata.is_file() {
                continue;
            }
            allocated =
                allocated.saturating_add(super::allocation::bytes(&metadata)?.min(reserved));
            files.push(file);
        }
        // st_blocks measures actual allocated blocks, not logical bytes,
        // nor the provisional resident estimate for deferred filesystems.
        let available = if files.is_empty() {
            available
        } else {
            store.available_bytes()?
        };
        drop(files);
        Ok((available, allocated.min(self.charges.forecast)))
    }
}

impl NativeStore {
    pub(super) fn track_staging_write(
        &self,
        path: &std::path::Path,
        reserved: u64,
    ) -> Result<Option<Arc<WriteForecast>>> {
        if self.inner.space_policy.is_none() {
            return Ok(None);
        }
        let write = Arc::new(WriteForecast {
            path: path.to_owned(),
            reserved: AtomicU64::new(reserved),
        });
        self.inner
            .space
            .lock()
            .map_err(|_| anyhow!("native space lock poisoned"))?
            .register_write(&write);
        Ok(Some(write))
    }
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

/// Monotonic elapsed times for the actual work in a maintenance pass.
/// Total also includes policy observation, locking, and trace callbacks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpaceMaintenanceTiming {
    pub total: Duration,
    pub preparation: Duration,
    pub planning: Duration,
    pub retirement: Duration,
    pub garbage_collection: Duration,
    pub compaction: Duration,
}

fn timed<T>(elapsed: &mut Duration, operation: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let result = operation();
    *elapsed = elapsed.saturating_add(started.elapsed());
    result
}

/// Result of a bounded physical-space and resident-content maintenance pass.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Atomic retirement batches committed during this pass, including partial-owner selections.
    pub evicted_groups: usize,
    /// A planned group was no longer claimable; remaining groups were not applied.
    pub plan_invalidated: bool,
    pub timing: SpaceMaintenanceTiming,
    /// Advisory batch estimate; concurrent pins/publications can change actual reclaim.
    pub reclamation: Option<ReclamationPlan>,
    /// Redundant singleton metadata removed without unreferencing any blob.
    pub compacted_retention_roots: usize,
    /// Content unlinked and durably retired from the allocation ledger.
    pub collected_blobs: u64,
    /// Bounded GC scans, including the initial pending-only pass.
    pub collection_passes: usize,
    pub collected_logical_bytes: u64,
    pub collected_allocated_bytes: u64,
    pub collected_demand_allocated_bytes: ReclamationDemand,
    /// Changed durable cumulative witness counters, not a free-space measurement.
    pub eviction_regret: Option<super::EvictionRegret>,
    pub collection_failures: u64,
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
        Ok(self.staging_space(policy)?.0)
    }

    fn staging_space(&self, policy: SpacePolicy) -> Result<(u64, u64)> {
        let stat = rustix::fs::statvfs(&self.inner.root)?;
        let capacity = stat
            .f_blocks
            .checked_mul(stat.f_frsize)
            .context("filesystem capacity overflow")?;
        let available = stat
            .f_bavail
            .checked_mul(stat.f_frsize)
            .context("available filesystem size overflow")?;
        Ok((
            capacity.saturating_sub(policy.min_available_bytes),
            available,
        ))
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

    /// Return a bounded residency summary of committed live membership.
    /// Unchanged snapshots are shared; ordinary updates apply only membership
    /// deltas, with full reconstruction on resize or journal overflow.
    /// # Errors
    /// Returns an error for index failure.
    pub fn blob_residency(&self) -> Result<Option<crate::BlobResidency>> {
        self.inner.reclamation_changes.residency(&self.inner.db)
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

    // A caller has already opened a verified physical source. Usage is
    // advisory: never fail a delivery because its observation failed.
    pub(crate) fn record_delivery_open(&self, id: ContentId) {
        if let Err(error) = self.record_indexed_usage(UsageRoot::Blob(id, DemandKind::Delivery)) {
            log::warn!("could not observe native CAS source delivery: {error:#}");
        }
    }

    #[cfg(test)]
    pub(crate) fn tree_usage_hits(&self, id: crate::TreeId) -> Result<u64> {
        Ok(self
            .inner
            .lock_pins()?
            .usage
            .get(&UsageRoot::Tree(id))
            .map_or(0, |record| record.hits))
    }

    pub(super) fn record_indexed_usage(&self, root: UsageRoot) -> Result<()> {
        let mut pins = self.inner.lock_pins()?;
        // A known score belongs to a committed root; retirement removes
        // the score under this same lock after the index transaction.
        // This fast path avoids a database read on ordinary reuse.
        if pins.usage.contains_key(&root) {
            pins.touch_indexed(root, self.inner.demand_generation);
            return Ok(());
        }
        let read = self.inner.db.begin_read()?;
        let exists = match root {
            UsageRoot::Result(id) => read.open_table(RESULTS)?.get(&id.0)?.is_some(),
            UsageRoot::Tree(id) => {
                read.open_table(TREES)?.get(&id.0)?.is_some()
                    || read
                        .open_table(super::SINGLETON_TREES)?
                        .get(&id.0)?
                        .is_some()
            }
            UsageRoot::Blob(id, _) => {
                // Pending content can still serve an authorized reader. Its
                // record survives resurrection but is retired with GC.
                read.open_table(super::BLOBS)?.get(&id.0)?.is_some()
                    || read
                        .open_table(super::PENDING_DELETIONS)?
                        .get(&id.0)?
                        .is_some()
            }
        };
        if exists {
            pins.touch_indexed(root, self.inner.demand_generation);
        }
        drop(pins);
        Ok(())
    }

    /// Persist only dirty usage records in one bounded write transaction,
    /// avoiding synchronous database writes on cache hits.
    /// # Errors
    /// Returns an error if the usage index is unavailable.
    pub fn checkpoint_usage(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        self.flush_input_demand()?;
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
    pub async fn wait_for_space_maintenance(&self, previous: Option<&SpaceReport>) {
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
        let started = Instant::now();
        #[cfg(target_os = "linux")]
        self.flush_input_demand()?;
        self.reconcile_allocations(4096)?;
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
        self.expire_eviction_witnesses()?;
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
        let preparation = started.elapsed();
        let mut report = self.reclaim_observed(
            policy,
            incoming,
            || {
                let mut state = self
                    .inner
                    .space
                    .lock()
                    .map_err(|_| anyhow!("native space lock poisoned"))?;
                self.inner.space_released.apply(&mut state.charges)?;
                let mut charges = state.charges;
                let target = policy
                    .target_available_bytes
                    .max(policy.min_available_bytes.saturating_add(incoming.forecast));
                let (available, credit) = state.observe_writes(
                    self,
                    self.available_bytes()?,
                    charges.forecast,
                    target,
                )?;
                drop(state);
                charges.forecast -= credit;
                Ok((available, charges))
            },
            observe_eviction,
        )?;
        report.timing.preparation = preparation;
        if report.target_satisfied && report.evicted_roots == 0 {
            report.compacted_retention_roots = timed(&mut report.timing.compaction, || {
                self.compact_retention(policy.max_evictions_per_pass)
            })?;
        }
        let regret = self.eviction_regret()?;
        {
            let mut state = self
                .inner
                .space
                .lock()
                .map_err(|_| anyhow!("native space lock poisoned"))?;
            if state.last_regret != Some(regret) {
                report.eviction_regret = Some(regret);
                state.last_regret = Some(regret);
            }
        }
        report.timing.total = started.elapsed();
        Ok(Some(report))
    }

    #[cfg(test)]
    fn reclaim(
        &self,
        policy: SpacePolicy,
        mut reservations: impl FnMut() -> Result<SpaceCharges>,
        incoming: SpaceDemand,
        mut available: impl FnMut() -> Result<u64>,
        observe_eviction: impl FnMut(EvictionObservation),
    ) -> Result<SpaceReport> {
        self.reclaim_observed(
            policy,
            incoming,
            || {
                let charges = reservations()?;
                Ok((available()?, charges))
            },
            observe_eviction,
        )
    }

    fn reclaim_observed(
        &self,
        policy: SpacePolicy,
        incoming: SpaceDemand,
        mut space: impl FnMut() -> Result<(u64, SpaceCharges)>,
        mut observe_eviction: impl FnMut(EvictionObservation),
    ) -> Result<SpaceReport> {
        let targets = ReclaimTargets::new(self, policy, incoming)?;
        let mut pass = ReclaimPass::default();
        pass.collect(self, policy.gc_batch)?;
        pass.progress = pass.collected.blobs != 0;
        let mut observe = |check_queue: bool| -> Result<_> {
            let (available, charges) = space()?;
            let read = self.inner.db.begin_read()?;
            let allocated = super::allocation::totals(&read)?;
            let count = if check_queue {
                read.open_table(super::PENDING_DELETIONS)?.len()?
            } else {
                0
            };
            Ok((
                available,
                allocated.resident()?,
                charges,
                PendingQueue {
                    bytes: allocated.pending,
                    count,
                },
            ))
        };
        let (mut free, mut resident, mut charges, _) = observe(false)?;
        #[cfg(target_os = "linux")]
        if targets.needs_reclaim(self, free, resident, charges)? {
            timed(&mut pass.timing.planning, || self.drop_idle_views(None))?;
            let previous_free = free;
            (free, resident, charges, _) = observe(false)?;
            pass.progress |= free > previous_free;
        }
        let deficit = targets.reclaim_deficit(self, free, resident, charges)?;
        if deficit != 0 {
            let plan = timed(&mut pass.timing.planning, || {
                self.plan_evictions_for(policy.max_evictions_per_pass, deficit)
            })?;
            pass.reclamation = Some(plan.report);
            let previous_free = free;
            let mut queue_after_gc;
            (free, resident, charges, queue_after_gc) = observe(true)?;
            pass.progress |= free > previous_free;
            let mut deficit = targets.reclaim_deficit(self, free, resident, charges)?;
            let mut start = 0;
            let mut uncollected = false;
            for end in plan.batch_ends {
                if deficit == 0 {
                    break;
                }
                let observations = timed(&mut pass.timing.retirement, || {
                    self.evict_batch(&plan.targets[start..end])
                })?;
                if observations.is_empty() {
                    // A concurrent lease may have blocked an earlier group.
                    // Later selections can depend on that group, so replan.
                    pass.plan_invalidated = true;
                    break;
                }
                start = end;
                pass.evicted_roots += observations.len();
                pass.evicted_groups += 1;
                for event in observations {
                    observe_eviction(event);
                }
                pass.progress = true;
                uncollected = true;
                if end == plan.targets.len() {
                    break;
                }
                let pending;
                (free, resident, charges, pending) = observe(true)?;
                // Retirement still commits and notifies one owner set at a time.
                // Keep small sets in the real pending queue until a bounded GC
                // can serve a waiter, reach the target, or fill its object batch.
                deficit = targets.reclaim_deficit(self, free, resident, charges)?;
                if pending.grew_by(
                    queue_after_gc,
                    policy.gc_batch,
                    targets.collection_threshold(free, resident, charges, deficit),
                ) {
                    pass.collect(self, policy.gc_batch)?;
                    uncollected = false;
                    (free, resident, charges, queue_after_gc) = observe(true)?;
                    deficit = targets.reclaim_deficit(self, free, resident, charges)?;
                }
            }
            if uncollected {
                // A later pin can invalidate the plan after earlier commits.
                pass.collect(self, policy.gc_batch)?;
                (free, resident, charges, _) = observe(false)?;
            }
        }
        pass.report(&targets, free, resident, charges)
    }

    #[cfg(test)]
    fn eviction_candidates(&self, limit: usize) -> Result<Vec<EvictionTarget>> {
        Ok(self.plan_evictions(limit)?.targets)
    }
}

#[derive(Default)]
struct ReclaimPass {
    timing: SpaceMaintenanceTiming,
    collection_passes: usize,
    collected: super::GarbageCollected,
    progress: bool,
    evicted_roots: usize,
    evicted_groups: usize,
    plan_invalidated: bool,
    reclamation: Option<ReclamationPlan>,
}

impl ReclaimPass {
    fn collect(&mut self, store: &NativeStore, batch: usize) -> Result<()> {
        self.collection_passes += 1;
        self.collected
            .merge(timed(&mut self.timing.garbage_collection, || {
                store.collect_garbage(batch)
            })?);
        Ok(())
    }

    fn report(
        self,
        targets: &ReclaimTargets,
        free: u64,
        resident: u64,
        charges: SpaceCharges,
    ) -> Result<SpaceReport> {
        let net_available = free.saturating_sub(charges.forecast);
        let projected_resident = resident.saturating_add(charges.admitted);
        let physical_deficit = targets.available.saturating_sub(net_available);
        let resident_deficit = projected_resident.saturating_sub(targets.resident);
        let target_satisfied = physical_deficit == 0 && resident_deficit == 0;
        let next_pass_after = if self.progress {
            pressure_delay(
                physical_deficit,
                targets
                    .available
                    .saturating_sub(targets.policy.min_available_bytes),
            )
            .min(pressure_delay(
                resident_deficit,
                targets
                    .policy
                    .resident_limit()
                    .saturating_sub(targets.resident),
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
            evicted_roots: self.evicted_roots,
            evicted_groups: self.evicted_groups,
            plan_invalidated: self.plan_invalidated,
            timing: self.timing,
            reclamation: self.reclamation,
            compacted_retention_roots: 0,
            collected_blobs: self.collected.blobs,
            collection_passes: self.collection_passes,
            collected_logical_bytes: self.collected.logical_bytes,
            collected_allocated_bytes: self.collected.allocated_bytes,
            collected_demand_allocated_bytes: self.collected.demand_allocated_bytes,
            eviction_regret: None,
            collection_failures: u64::try_from(self.collected.failed.len())?,
            minimum_satisfied: net_available >= targets.policy.min_available_bytes
                && projected_resident <= targets.policy.resident_limit(),
            target_satisfied,
            next_pass_after,
        })
    }
}

#[derive(Clone, Copy)]
struct PendingQueue {
    bytes: u64,
    count: u64,
}

impl PendingQueue {
    // Preexisting pinned or failed pending files were already offered to
    // GC. Re-counting them would force a useless scan after every root.
    const fn grew_by(self, baseline: Self, batch: usize, bytes: u64) -> bool {
        self.count.saturating_sub(baseline.count) >= batch as u64
            || self.bytes.saturating_sub(baseline.bytes) >= bytes
    }
}

/// Admission-aware pressure targets shared by every observation in a pass.
struct ReclaimTargets {
    policy: SpacePolicy,
    incoming: SpaceDemand,
    staging_limit: u64,
    available: u64,
    resident: u64,
}

impl ReclaimTargets {
    fn new(store: &NativeStore, policy: SpacePolicy, incoming: SpaceDemand) -> Result<Self> {
        // Forecasts consume filesystem headroom; verified admitted files
        // already occupy filesystem blocks and consume resident headroom.
        Ok(Self {
            policy,
            incoming,
            staging_limit: store.staging_limit(policy)?,
            available: policy
                .target_available_bytes
                .max(policy.min_available_bytes.saturating_add(incoming.forecast)),
            resident: policy.target_resident_bytes.map_or(u64::MAX, |target| {
                target.min(policy.resident_limit().saturating_sub(incoming.resident))
            }),
        })
    }

    fn collection_threshold(
        &self,
        free: u64,
        resident: u64,
        charges: SpaceCharges,
        deficit: u64,
    ) -> u64 {
        // Do not wait for the soft retention target to expose enough real
        // space for an admission already refused at the hard watermark.
        let physical = self
            .policy
            .min_available_bytes
            .saturating_add(self.incoming.forecast)
            .saturating_sub(free.saturating_sub(charges.forecast));
        let resident = resident
            .saturating_add(charges.admitted)
            .saturating_add(self.incoming.resident)
            .saturating_sub(self.policy.resident_limit());
        [physical, resident]
            .into_iter()
            .filter(|gap| *gap != 0)
            .fold(deficit, u64::min)
    }

    fn needs_reclaim(
        &self,
        store: &NativeStore,
        free: u64,
        resident: u64,
        charges: SpaceCharges,
    ) -> Result<bool> {
        Ok(self.reclaim_deficit(store, free, resident, charges)? != 0)
    }

    fn reclaim_deficit(
        &self,
        store: &NativeStore,
        free: u64,
        resident: u64,
        charges: SpaceCharges,
    ) -> Result<u64> {
        let physical =
            if charges.forecast <= self.staging_limit.saturating_sub(self.incoming.forecast) {
                self.available
                    .saturating_sub(free.saturating_sub(charges.forecast))
            } else {
                0
            };
        let resident = if charges.admitted
            <= self
                .policy
                .resident_limit()
                .saturating_sub(self.incoming.resident)
        {
            store
                .confirmed_resident(resident)?
                .saturating_add(if store.inner.allocation_policy.deferred() {
                    0
                } else {
                    charges.admitted
                })
                .saturating_sub(self.resident)
        } else {
            0
        };
        Ok(physical.max(resident))
    }
}

mod eviction;
pub(super) use eviction::{
    ReclamationChanges, ReclamationIndex, ReclamationJournal, preview_reclamation,
};
pub use eviction::{ReclamationDemand, ReclamationPlan};
mod retention;

// A six-hour half life makes a burst of recent requests matter without
// preserving yesterday's popularity forever. Linear interpolation between
// powers of two bounds the approximation error to about six percent.
const REUSE_HALF_LIFE_MS: u64 = 6 * 60 * 60 * 1000;
const HIT_UNIT: u64 = 1 << 16;
// Demand batches normally contain many observations within this window.
// Quantizing only policy heat (not the observed last-access time) avoids
// repeated fixed-point truncation and permits an exact count per bucket.
pub(in crate::store) const HEAT_BUCKET_MS: u64 = 60_000;

fn decay_heat(heat: u64, elapsed: u64) -> u64 {
    let shifts = elapsed / REUSE_HALF_LIFE_MS;
    if shifts >= 64 {
        return 0;
    }
    let remainder = elapsed % REUSE_HALF_LIFE_MS;
    let value = u128::from(heat >> shifts) * u128::from(2 * REUSE_HALF_LIFE_MS - remainder)
        / u128::from(2 * REUSE_HALF_LIFE_MS);
    u64::try_from(value).unwrap_or(u64::MAX)
}

impl UsageRecord {
    pub(super) fn prior_heat(self) -> u64 {
        if self.hits == 0 {
            0
        } else {
            (u64::from(self.hits.ilog2()) + 1) * HIT_UNIT
        }
    }

    fn observe(&mut self, count: u64, observed: u64) {
        let newest = self.last_used_ms.max(observed);
        let bucket = newest / HEAT_BUCKET_MS;
        self.recent_hits_q16 = decay_heat(
            self.recent_hits_q16,
            (bucket - self.last_used_ms / HEAT_BUCKET_MS) * HEAT_BUCKET_MS,
        )
        .saturating_add(decay_heat(
            count.saturating_mul(HIT_UNIT),
            (bucket - observed / HEAT_BUCKET_MS) * HEAT_BUCKET_MS,
        ));
        self.hits = self.hits.saturating_add(count);
        self.last_used_ms = newest;
    }
}

/// Estimate saved work in fixed-point milliseconds, relative to a stable
/// anchor. A result uses measured execution cost; a source/tree uses a
/// transfer prior (5ms setup plus 100MiB/s). Actual allocated bytes are the
/// denominator in the planner, independent of logical/transfer size.
fn retention_value(
    heat: u64,
    last_used_ms: u64,
    regeneration_ms: u64,
    logical: u64,
    anchor: u64,
) -> u128 {
    let cost = if regeneration_ms != 0 {
        regeneration_ms
    } else {
        5_u64.saturating_add(logical.div_ceil(100 * 1024))
    };
    let value = u128::from(heat) * u128::from(cost);
    let offset = i128::from(last_used_ms / HEAT_BUCKET_MS * HEAT_BUCKET_MS) - i128::from(anchor);
    let half = i128::from(REUSE_HALF_LIFE_MS);
    let exponent = offset.div_euclid(half);
    if exponent < -120 {
        return 0;
    }
    // Reserve enough headroom to sum even very large ownership graphs.
    let base = value.saturating_mul(1 << 16).min(1 << 90);
    let fraction = offset.rem_euclid(half).unsigned_abs();
    let scale = u128::from(REUSE_HALF_LIFE_MS);
    let weighted = base * (scale + fraction) / scale;
    if exponent >= 0 {
        weighted
            .saturating_mul(1_u128 << exponent.min(32).unsigned_abs())
            .min(1 << 90)
    } else {
        weighted >> exponent.unsigned_abs()
    }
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
        self.reclamation_usage_changed(root);
    }

    pub(super) fn touch(&mut self, root: UsageRoot) {
        self.touch_at(root, now_ms());
    }

    fn touch_at(&mut self, root: UsageRoot, observed: u64) {
        let record = self.usage.entry(root).or_default();
        record.observe(1, observed);
        self.dirty_usage.insert(root);
        self.reclamation_usage_changed(root);
    }

    pub(super) fn record_regeneration(&mut self, root: UsageRoot, elapsed: Duration) {
        let sample = u64::try_from(elapsed.as_millis())
            .unwrap_or(u64::MAX)
            .clamp(1, 7 * 24 * 60 * 60 * 1000);
        let record = self.usage.entry(root).or_default();
        // EWMA avoids treating one contended build as a permanent expense.
        record.regeneration_ms = if record.regeneration_ms == 0 {
            sample
        } else {
            (3 * record.regeneration_ms + sample).div_ceil(4)
        };
        self.dirty_usage.insert(root);
        self.reclamation_usage_changed(root);
    }

    fn reclamation_usage_changed(&mut self, root: UsageRoot) {
        if let Some(changes) = &mut self.reclamation_usage {
            changes.insert(root);
            if changes.len() > 262_144 {
                self.reclamation_usage = None;
            }
        }
    }

    fn touch_indexed(&mut self, root: UsageRoot, generation: u64) {
        if let UsageRoot::Blob(id, kind) = root {
            self.touch_blob(id, kind, now_ms(), generation);
        } else {
            self.touch(root);
        }
    }

    pub(super) fn demand_observations(&self, id: ContentId) -> [Option<UsageRecord>; 2] {
        DemandKind::ALL.map(|kind| self.usage.get(&UsageRoot::Blob(id, kind)).copied())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn touch_input_count(
        &mut self,
        id: ContentId,
        first: u64,
        last: u64,
        count: u32,
        generation: u64,
    ) {
        self.touch_blob(id, DemandKind::Input, first, generation);
        let record = self
            .usage
            .entry(UsageRoot::Blob(id, DemandKind::Input))
            .or_default();
        record.observe(u64::from(count.saturating_sub(1)), last);
    }

    pub(super) fn touch_successful_input(&mut self, id: ContentId, observed: u64, generation: u64) {
        let root = UsageRoot::Blob(id, DemandKind::Input);
        if self
            .usage
            .get(&root)
            .is_none_or(|record| record.demand_generation != generation)
        {
            self.touch_blob(id, DemandKind::Input, observed, generation);
        }
        let record = self.usage.entry(root).or_default();
        if record.successful_at_ms.is_none() {
            record.successful_at_ms = Some(observed);
            self.dirty_usage.insert(root);
        }
    }

    pub(super) fn touch_blob(
        &mut self,
        id: ContentId,
        kind: DemandKind,
        observed: u64,
        generation: u64,
    ) {
        let root = UsageRoot::Blob(id, kind);
        self.touch_at(root, observed);
        let record = self.usage.entry(root).or_default();
        record.demand_generation = generation;
        record.first_observed_at_ms.get_or_insert(observed);
    }
}

/// Prospective physical write capacity. This is intentionally independent of
/// the resident allocation limit; verified files are charged only after fsync.
pub struct StageBudget {
    store: NativeStore,
    reserved: u64,
    write: Option<Arc<WriteForecast>>,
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
            let forecast = self
                .budget
                .store
                .staging_forecast(next, self.budget.store.physical_encoding())
                .map_err(io::Error::other)?;
            // Small streams reserve little; larger streams amortize the
            // capacity query and global lock over progressively larger reads.
            let slack = forecast.clamp(128 << 10, 4 << 20);
            self.budget
                .grow_with_slack(forecast, slack)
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
            write: None,
        }
    }

    pub(super) fn track_file(&mut self, path: &std::path::Path) -> Result<()> {
        ensure!(self.write.is_none(), "staging budget already tracks a file");
        self.write = self.store.track_staging_write(path, self.reserved)?;
        Ok(())
    }

    // Reserve capacity before writing the header, and grow the reservation
    // as unbounded generated content arrives. The budget owns its store.
    fn encode_content(
        &mut self,
        reader: impl std::io::Read,
        bound: Option<u64>,
    ) -> Result<(tempfile::NamedTempFile, BlobRef)> {
        let encoding = self.store.physical_encoding();
        self.grow_for_blob(bound.unwrap_or(0), encoding)?;
        let mut file = tempfile::NamedTempFile::new_in(self.store.root().join("staging"))?;
        self.track_file(file.path())?;
        let reference = crate::blob_codec::encode_as(
            encoding,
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

    pub(crate) fn stage_content(
        mut self,
        reader: impl std::io::Read,
        bound: Option<u64>,
    ) -> Result<super::StagedBlob> {
        use std::os::unix::fs::PermissionsExt as _;
        let (file, reference) = self.encode_content(reader, bound)?;
        let (file, path) = file.into_parts();
        file.set_permissions(std::fs::Permissions::from_mode(0o400))?;
        file.sync_all()?;
        let encoding = self.store.physical_encoding();
        self.admit_verified_file(&file, path, reference, encoding)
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
            write: None,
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
                .staging_forecast(expected.size, self.store.physical_encoding())?,
        )?;
        let staged = child.stage_content(reader.take(limit), Some(expected.size))?;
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
            write: None,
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
        let limit = size.checked_add(1).context("blob length overflow")?;
        self.try_stage_capture_with(size, |budget| {
            budget.encode_content(reader.take(limit), Some(size))
        })
    }

    /// Retain the private raw output as an independent snapshot where the
    /// filesystem supports cloning. Hash the destination, not the source.
    #[cfg(target_os = "linux")]
    pub(crate) fn try_stage_capture_file(
        &mut self,
        size: u64,
        source: &mut std::fs::File,
        check: &mut crate::Checkpoint<'_>,
    ) -> Result<Option<super::CapturedStage>> {
        ensure!(
            self.store.physical_encoding() == crate::BlobEncoding::Raw,
            "raw capture requires raw storage"
        );
        self.try_stage_capture_with(size, |budget| {
            let mut file = tempfile::NamedTempFile::new_in(budget.store.root().join("staging"))?;
            let reference = if crate::try_reflink(source, file.as_file())? {
                crate::source::hash_file(
                    file.as_file(),
                    &rustix::fs::fstat(file.as_file())?,
                    check,
                )?
            } else {
                file.as_file().set_len(0)?;
                crate::blob_codec::encode_raw(
                    crate::checkpoint::CheckedReader::new(source, check)
                        .take(size.checked_add(1).context("blob length overflow")?),
                    file.as_file_mut(),
                    Some(size),
                )?
            };
            Ok((file, reference))
        })
    }

    #[cfg(target_os = "linux")]
    fn try_stage_capture_with(
        &mut self,
        size: u64,
        populate: impl FnOnce(&mut Self) -> Result<(tempfile::NamedTempFile, BlobRef)>,
    ) -> Result<Option<super::CapturedStage>> {
        use std::os::unix::fs::PermissionsExt as _;
        let forecast = self
            .store
            .staging_forecast(size, self.store.physical_encoding())?;
        match self.grow_to(forecast) {
            Ok(()) => (),
            Err(error) if error.is::<StageSpaceExhausted>() || error.is::<StageSpaceTooLarge>() => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
        let mut budget = self.split(forecast)?;
        let encoding = self.store.physical_encoding();
        let (file, reference) = populate(&mut budget)?;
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
            write: budget.write.take(),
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
        self.grow_with_slack(size, 0)
    }

    fn grow_with_slack(&mut self, size: u64, slack: u64) -> Result<()> {
        if self.reserved >= size {
            return Ok(());
        }
        let Some(policy) = self.store.inner.space_policy else {
            self.reserved = size;
            return Ok(());
        };
        let extra = size - self.reserved;
        let mut state = self
            .store
            .inner
            .space
            .lock()
            .map_err(|_| anyhow!("native space lock poisoned"))?;
        self.store.inner.space_released.apply(&mut state.charges)?;
        let (limit, available) = self.store.staging_space(policy)?;
        ensure!(
            size <= limit,
            StageSpaceTooLarge {
                requested: size,
                limit
            }
        );
        let need = state
            .charges
            .forecast
            .checked_add(extra)
            .context("native write forecast overflow")?;
        let (available, credit) =
            state.observe_writes(&self.store, available, need, policy.target_available_bytes)?;
        let outstanding = need.saturating_sub(credit);
        if available.saturating_sub(outstanding) < policy.min_available_bytes {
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
        // Speculative headroom must never reject a write that fits, nor
        // cross the target watermark by itself. Reserve it only from
        // presently unclaimed capacity and release it at sealing/drop.
        let slack = slack.min(limit - size).min(u64::MAX - need).min(
            available
                .saturating_sub(outstanding)
                .saturating_sub(policy.target_available_bytes),
        );
        state.charges.forecast = need + slack;
        self.reserved = size + slack;
        if let Some(write) = &self.write {
            write.reserved.store(self.reserved, Ordering::Relaxed);
        }
        drop(state);
        if available.saturating_sub(outstanding) < policy.target_available_bytes {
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
    pub(super) fn finish_verified(mut self, actual_bytes: u64) -> Result<StagingReservation> {
        let store = self.store.clone();
        let forecast = self.reserved;
        let write = self.write.take();
        let reservation = self.finish_forecast();
        reservation.reconcile_write(&store, forecast, actual_bytes, write.as_deref())?;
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
        self.reconcile_write(store, forecast, allocated, None)
    }

    pub(super) fn reconcile_write(
        &self,
        store: &NativeStore,
        forecast: u64,
        allocated: u64,
        write: Option<&WriteForecast>,
    ) -> Result<()> {
        self.adjust_staged(store, forecast, 0, allocated, write)
    }

    pub(super) fn replace_staged(
        &self,
        store: &NativeStore,
        previous: u64,
        actual: u64,
    ) -> Result<()> {
        self.adjust_staged(store, 0, previous, actual, None)
    }

    // One atomic update for both the per-reservation and aggregate counters.
    // Validate every delta before changing either ledger.
    fn adjust_staged(
        &self,
        store: &NativeStore,
        forecast: u64,
        previous: u64,
        allocated: u64,
        write: Option<&WriteForecast>,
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
        if let Some(write) = write {
            write.reserved.store(0, Ordering::Relaxed);
        }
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
        // Stop publishing allocation credit before releasing the forecast.
        drop(self.write.take());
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
